# Changelog

## 0.34.0 — 2026-12-11

**Quantum Lens.** Ask one question across your Journal, your Quantum Memory and your files, and see where each answer comes from.

- **A new Lens page** in the Private branch (`/lens`).
- **One search** over Journal notes, remembered things, kept chats and text files you add (plain text, or sealed `.qqf` files from the Vault, opened with your key in the page). Each source can be switched off.
- **Sources first**: passages are ranked with BM25 in the browser, the matching words are marked, and the answer cites them by number. Click a number to jump to its passage, or open the note.
- **Checked answers**: the on-device AI must cite a source for every sentence, and each sentence is checked against that source in words and numbers. If it does not match, your own words are shown instead.
- **The Journal's question box now asks Lens.**
- Files are read in this tab only and are not saved. Nothing is uploaded and nothing goes on chain. Code: `src/lens.js`, tests: `tests/lens.test.mjs`. Docs: docs/lens.md.
- Honest limits: Lens matches words, not meaning; it reads text files only for now; the AI is small and can be wrong.

## 0.33.0 — 2026-12-10

**Quantum Memory.** The on-device AI can remember you, sealed to your key.

- **A new Memory page** in the Private branch (`/memory`).
- **Remember things**: add them on the Memory page, or start a Private AI message with "Remember that …". When a question shares words with something you saved (or asks about "me"), up to five of them are added to that question, on this device. The privacy meter says how many were used.
- **Kept chats** (off by default): turn it on and each Private AI chat is kept. Open one to continue it, or forget it.
- **Forget**: one thing, one chat, or everything.
- **Stored only in this browser**, inside your encrypted data: AES-256-GCM under a key made from your Quantaquill key. Nothing is uploaded and nothing goes on chain. Code: `src/memory.js`, tests: `tests/memory.test.mjs`. Docs: docs/memory.md.
- Honest limits: the AI is small and can still be wrong; memory gives it context, it does not make answers true. Anyone who unlocks your key on this device can read your memory.

## 0.32.0 — 2026-12-10

**Quantum Relay** (preview). Other projects build an AI agent on Quantaquill, with no code and no server.

- **A new Relay branch** in the menu, with its own pages: Overview, Build an agent, My agents, Directory and API.
- **Build with a form**: name, instructions, AI model (bring your own key for OpenAI, OpenRouter, Groq, Together or Mistral), read-only Quill tools, answers per day and how long the key lasts. Your Quantaquill key signs the config in the browser; the relay checks it against your key on QuillBook, and the signed config is public on the agent's page.
- **Its own Agent Key on chain**: the relay makes the key, your key signs it over in one 0 ETH QuillBook record (prepare, simulate, you sign). The agent answers only once that record is on chain. It expires, and revoking it on the Agent page stops the agent.
- **Chat page and API**: every agent gets a chat page and an OpenAI-style endpoint. Each answer comes with a receipt signed with ML-DSA-65, which checks out on the Agent page, with `quill receipt verify` and with Quill MCP.
- **My agents**: pause, resume or delete, signed with your key. **Directory**: every listed live agent.
- **Relay fixes after the first live run**: the relay keeps a small index of QuillBook records and reads the public RPC at most once every 15 seconds (it answered 429 to the relay's server); an agent goes live from its transaction receipt; agents no longer write a made-up signature line; bold text shows in answers.
- Honest limits: not private (questions pass through the relay and your AI provider); the relay holds the agent key, sealed, limited, expiring and revocable; a receipt proves who answered, not that it is true. Docs: docs/relay.md.

## Browser extension 0.31.0 — 2026-12-10

- **Quantaquill as a browser extension** (Chromium browsers, Manifest V3). Source in `extension/`; build with `npm run build && npm run ext`, which writes `dist-ext/`.
- The whole app runs from the extension's own files: Quantum Vault (with Guardians and Quantum Will), Journal, Whisper, Capsule, Keys, Sign, Notary checks, Lookup, Messages, Agent, Safe Check and more. Your key stays in this browser, in the extension's own storage.
- A toolbar menu opens any tool in a tab. Right-click menus: **Open with Quantaquill** (a sealed envelope or a Quantaquill link), **Save to Quantaquill Journal (encrypted)** and **Look up on Quantaquill**.
- Honest limits: wallets don't connect inside extension pages, so steps that write to the chain (publish a key, notary and claim records, Will check-ins) say so and point to quantaquill.com. Reading the chain works. Share links point to quantaquill.com.

## 0.31.0 — 2026-12-10

Quantum Vault: **Quantum Will**.

- **Guardians act only after you stop checking in.** When sealing with Vault Guardians, turn on Quantum Will, connect your wallet and pick a limit: 30, 90, 180 or 365 days. The address and the limit are signed into the file, so nobody can change them.
- **Check in.** A new card on the Vault page sends a check-in from your wallet: a QuillBook record, 0 ETH, only the network fee. Prepared and simulated first, then you sign. "See my last check-in" reads it back from the chain.
- **Release waits for the limit.** When a guardian opens the file, the page reads the owner's check-ins on Robinhood Chain and shows the last one and the days left. Releasing a share is refused until the owner has gone longer than the limit without a check-in (counted from the newest check-in, or from when the file was sealed).
- CLI: `quill seal … --guardian … --will 90 --owner 0x…`, `quill will <file.qqf>` for the status, and `quill share` checks the will before releasing. The CLI never sends transactions: check in on the website.
- Honest limits: the will is a rule that the Quantaquill app and CLI follow, not a lock in the math. Guardians are still people you trust. Files with a will need Quantaquill 0.31 or later.

## 0.30.0 — 2026-12-09

Quantum Vault upgrade: **Vault Guardians**.

- **A sealed file that opens only when enough people you trust agree.** On the Vault page, turn on Vault Guardians, pick 2 to 10 guardians (by 0x address or contact) and how many are needed, for example 2 of 3. The file key is split with Shamir's secret sharing; each guardian's share is sealed to their key. Fewer shares than needed reveal nothing about the file key, whatever computer is used. Leave "Me" ticked to keep opening it yourself, or untick it so even you need the guardians. For inheritance and emergency backups.
- **Release a share.** A guardian opens the sealed file and is told they are guardian 2 of 3 (for example). They release their share to the person who should open it, by 0x address (key read from QuillBook) or to themselves. The share is sealed to that person and signed by the guardian, saved as a small `.qqg` file to send them. A share released to someone else, or for another file, is refused.
- **Open with shares.** The person opening loads the `.qqg` files; the file opens as soon as there are enough, and then works like any other: list, View, Save.
- CLI: `quill seal … --guardian <0x…|card> --guardian … --need 2`, `quill share <file.qqf> --to <0x…|card>` and `quill open <file.qqf> --share a.qqg --share b.qqg`.
- Nothing is sent anywhere by the app and no transaction is needed. The guardian files only work with Quantaquill 0.30 or later.

## 0.29.0 — 2026-12-09

Quantum Vault upgrade.

- **Seal to any 0x address.** Type an address on the Vault page and its current key is read from QuillBook, checked (proof, rotations, revocations) and added as a recipient. No key card swap first. Addresses without a key, or whose key was revoked, are refused with the reason.
- **Many files, one seal.** Pick several files or a whole folder. They are packed into one plain ZIP (no compression, folders kept, repeated names get " (2)") and sealed as one `.qqf`, up to 200 MB in total and 500 files. After opening, every file is listed and can be saved on its own, or all together as the .zip.
- **See it before you save.** After opening, photos (PNG, JPEG, GIF, WebP, AVIF, BMP), PDFs and text files can be viewed in the page. The kind is taken from the file name and the preview is built with that fixed type; nothing leaves the device. Text shows the first 512 KB.
- CLI: `quill seal a.pdf b.jpg --to 0x…` seals several files into one; `quill open` says how many files are inside.
- The page now allows `frame-src blob:` so a PDF made on the device can be shown in the page.

## 0.28.3 — 2026-12-09

- On wide screens the chart now uses the full width: Quantaquill moves further left and the tools further right.

## 0.28.2 — 2026-12-09

- **The tool chart now fits on one screen.** The cards are smaller and closer together, so all 20 tools show at once.
- The "find a tool" box above the chart is gone.

## 0.28.1 — 2026-12-09

- **Every time on the site is now in UTC**, with "UTC" next to it, the same for everyone: key histories, Lookup, agent keys, receipts, claims, Quantum Guard, the Status page and sealed files. Before, most times followed the visitor's own clock, with no time zone shown.
- **Tool tree as a chart**: every branch and tool sits in its own rounded card with a status dot, with more room between them and across the screen. It now reads left to right: Quantaquill, then the four branches, then every tool on one line. Branches are bundles of fine strands that twist like a cable and open out across the side of each card, with small beads running along them. Only the Quantaquill card still glows.
- Quantum Seal: "Opens" is entered in UTC. Time capsules open at 00:00 UTC on the chosen day.
- CLI 0.28.1 (no other changes).

## 0.28.0 — 2026-12-09

**Agent Key.** Your agent signs with its own key, never with yours.

- **Issue an agent key** on the Agent page: a new ML-DSA-65 and SLH-DSA key made on your device, signed over by your Quantaquill key in one 0 ETH QuillBook record (`QQI1` kind `0x02`). The agent key signs the record too, so no one can publish a key they do not hold.
- **It expires**: 7, 30, 90 or 365 days. **Revoke it** at any time with one more record (kind `0x03`), from now or from an earlier UTC time you choose. Revoking your own key also ends every agent key it signed.
- **Key file** (`.qqak.json`), shown once, lockable with a passphrase (scrypt + AES-256-GCM). Keep it only where your agent runs.
- **Receipts** signed with an agent key name it (`A-XXXX-…`) and check out only inside its window: after it was issued, before it expired or was revoked. The Agent page, `quill receipt verify` and Quill MCP show which agent key signed and its status.
- **Agent page**: sign a receipt with an agent key file, list your agent keys with their status, revoke one.
- **CLI 0.28.0**: `quill receipt sign --agent-key <file>` (passphrase from `QUILL_AGENT_PASSPHRASE` or asked), `quill agent keys <0x…>`.
- **Quill MCP**: `quill_agent` returns `agent_keys`; `quill_receipt` names the agent key. Still read-only.
- **Quill API**: each address file has its `agent_keys`.
- Docs: docs/agent.md, and the agent key records and file in docs/format.md.
- Tests: records, ids and key files, issue, sign and expiry, forged and copied records, revoke from a time, owner key revoked, and the MCP tools (126 tests in total).

## 0.27.1 — 2026-12-09

- Agent page: Sign receipt now shows "Signing…" while it works, and the time it signed (UTC).
- Editing the question, answer or sources after signing clears the old receipt, so a stale receipt is never downloaded.

## 0.27.0 — 2026-12-09

**Quantum Agent.** Give an AI agent a quantum-safe identity, and sign every answer it gives.

- **Agent page** (`/agent`, on the Quantum branch of the tool tree): the address that published your Quantaquill key registers an AI agent with one 0 ETH QuillBook record (`QQI1`): a name, an optional link and what it does, signed with your ML-DSA-65 key. Update it the same way, or retire it with one more record.
- **Signed answer receipts**: the agent signs each answer on its own machine, with no transaction, into a `.qqr.json` receipt: the agent, the time, the SHA3-256 of the question, the answer and the sources, signed with ML-DSA-65, and SLH-DSA too if you choose. The text can be left out so only the hashes are shared.
- **Check a receipt** on the Agent page (paste or drop it), with `quill receipt verify`, or through Quill MCP. It checks out only if the key is one the agent's address published, in force at the receipt's time, and not one byte of the question, answer or sources has changed. A receipt shows who signed an answer, not that the answer is true.
- **Lookup** shows an address's registered agent, and its agent records.
- **CLI 0.27.0**: `quill agent <0x…>`, `quill agent list`, `quill receipt sign`, `quill receipt verify`.
- **Quill MCP**: two more read-only tools, `quill_agent` and `quill_receipt` (twelve in total). It still cannot sign anything.
- **Quill API**: `agents.json`, and each address file shows its registered agent.
- Docs: docs/agent.md, and the `QQI1` record and receipt format in docs/format.md.
- Tests: profiles and their limits, register, update, list and retire, forged and copied profiles, receipts with and without text and SLH-DSA, edited answers, the wrong agent, a key published later or revoked earlier, and the MCP tools.

## 0.26.0 — 2026-12-09

**Quill MCP.** AI assistants can now read Quantaquill, and only read.

- **`quill mcp`**: a Model Context Protocol server over stdio, built into the CLI (`quill.mjs`, Node.js 20+). Add `node /full/path/to/quill.mjs mcp` to any MCP client.
- **Ten read-only tools**: `quill_lookup`, `quill_key`, `quill_history`, `quill_security`, `quill_notary`, `quill_cosigners`, `quill_agreements`, `quill_vouches`, `quill_timeseal`, `quill_status`. Each answers with a short text and the same facts as JSON, with times in UTC and explorer links.
- **Nothing can be written.** It never opens your key file, never asks for a passphrase, never signs and never sends a transaction. It reads only the public Robinhood Chain RPC. Files are given by SHA-256, so it never reads your files either.
- Signatures and key histories are checked with the same code as the site and the CLI, so a node can hide records but cannot forge one.
- **Quill API**: the same read-only tools as static JSON at quantaquill.com/api/, for agents that can only read web pages. `index.json` lists every address and file on QuillBook; `address/<0x…>.json` has its key, history, Quantum Security score and vouches; `file/<sha256>.json` has its records, co-signers and agreements; `status.json` the live chain checks. Rebuilt about every hour by the Pages workflow, with no server and no key. Docs: docs/api.md.
- **CLI 0.26.0**: `quill mcp`. The CLI page on the site shows how to set it up. Docs: docs/mcp.md.
- Tests: the protocol handshake, every tool marked read-only, a check that the MCP code has no write path, key, history, lookup and security on a fake chain, bad input as a tool error, and the stdio server end to end (115 tests in total).

## 0.25.1 — 2026-12-09

**A new look.** The whole site is dark, and every tool hangs on one tree.

- **Dark theme** on every page.
- **The tool tree** on the home page replaces the top menu and its *More* list. Quantaquill is the root, with four branches (Private, Quantum, Learn, QUILL) and all 19 tools as leaves. Point at a tool and its path lights up; click it to open the page. The branches move gently and light runs along them. On a phone, tap a branch to open it.
- **Find a tool**: a search box above the tree. Type and press Enter to open the first match. Ctrl K (or /) opens the tree with the search from any page.
- **← All tools** in the header on every tool page takes you back to the tree.
- **Titles** clear word by word from a soft blur, in place of the random-letter effect.
- Nothing changed in keys, sealing, records or the CLI. Tests: 109, all passing.

## 0.25.0 — 2026-12-08

**Quantum Guard.** If your wallet is ever taken, your key can't be swapped at once.

- On the Keys page, **Quantum Guard**: one 0 ETH QuillBook record (`QQG1`), signed by your key in force. Once on, it stays on.
- With Guard on, **a new key waits 3 days** (by block time) before it counts. Until then everyone keeps sealing to your old key.
- **Proof of possession**: within those 3 days the new key has to sign that exact change (`QQA1`), so a key nobody holds can't be pushed in. The app sends this proof for you, as the last step of publishing or rotating.
- **No old keys**: a key this address used before can never come back.
- **Cancel**: until the time is up, your key in force, or its backup key (SLH-DSA), can cancel the waiting change (`QQC1`). A revoke by the wallet alone waits 3 days too and can be cancelled; a revoke signed by the key still counts at once. One change waits at a time.
- **Lookup** and `quill history` show Guard, the change that is waiting (when it counts, whether it proved itself, whether it was cancelled) and the changes Guard stopped, with the reason.
- **Quantum Security**: an eleventh check, *Quantum Guard on* (5 points). It warns when a key change that is not the key on this device is waiting.
- **CLI 0.25.0**: `quill history` prints Guard.
- Records: see docs/format.md. Trust notes: docs/threat-model.md. Apps from before 0.25 ignore Guard records.
- New FAQ entry: What is Quantum Guard?
- Tests: Guard needing the key in force, a rotation that waits and then links, a key that never proved itself, cancel in time, too late and by the wrong key, a reused key, two changes at once, a wallet-only revoke that waits, cancel by the backup key, and the app's steps on a fake chain (109 tests in total).

## 0.24.1 — 2026-12-08

- **Fix: old files from the offline cache.** The offline helper (service worker) served files other than the page and app code from its cache first, so a browser that had visited before could keep showing an old `/build.json` (the Status page read *Quantaquill 0.17.0*) and an old `quill.mjs`. Every file from the site is now fetched from the network first; the cache is used only when offline. The old cache is cleared on the next visit.

## 0.24.0 — 2026-12-08

**Backup Key and Status.** A second, hash-based key for your key, and a live status page.

- On the Keys page, **Backup key**: a second signing key, SLH-DSA-SHA2-128s (FIPS 205), made from your same recovery code. Two 0 ETH QuillBook records: your key vouches for the backup key (`QQE1`, ML-DSA-65), and the backup key signs for itself (`QQB1`). Each is simulated, then signed in your wallet. Only the first backup key for a key counts.
- **Rotation with the backup key**: when the old key has a backup key on chain, a key change takes three steps. The old key signs the new one over with ML-DSA-65 (`QQR1`) and with its backup key (`QQR2`), then the new key is published.
- **Lookup** shows the backup key, how each key change was signed (ML-DSA, its backup key, or both) and how many key changes still check out with hash signatures alone, if ML-DSA is ever broken.
- **Quantum Security**: a tenth check, *Hash-based backup key on chain* (5 points).
- **Status page** (/status): live checks from your browser, every 60 seconds while it is open. Robinhood Chain RPC (chain id, latest block, its age, response time), the QuillBook contract (its code on chain matches, byte for byte, the code compiled from contracts/QuillBook.sol), and the QUILL token contract (symbol, decimals, total supply). A self-test of the post-quantum code on this device (SHA3-256, X-Wing, ML-DSA-65, SLH-DSA). An **On chain** card with every contract address, explorer links and this site's version. No server, so no history and no uptime number.
- **CLI 0.24.0**: `quill status` runs the same chain checks and self-test. `quill history` and `quill lookup` show backup keys; `quill history --hash-only` reads the key history counting only SLH-DSA links.
- Records: see docs/format.md. Trust notes: docs/threat-model.md.
- **Honest limits**: a backup key protects key changes signed with it, not keys that never had one. It cannot stop someone with your wallet from publishing a new key; readers see that change as unlinked.
- New FAQ entries: What is a backup key? What does the Status page check?
- Tests: adding a backup key, a wallet-only backup refused, rotation linked by the backup key in hash-only mode, only the first backup counting, chain checks against a fake RPC, a wrong contract code, and the self-test (99 tests in total).

## 0.23.0 — 2026-12-08

**Quantum Security.** How quantum-safe are you? One score from 0 to 100.

- On the Post-quantum page, **Quantum Security**: paste a wallet address (or press *Use my wallet*) and get one score from nine checks in three groups, each with what to do next.
  - **Your wallet** (40): its public key not revealed (never sent a transaction), no ETH or QUILL left on a revealed key, and a claim record on QuillBook that links it to an ML-DSA-65 key.
  - **Your Quantaquill key** (35): a key on this device, the key this wallet published on QuillBook and still in force (and the same as the one here), and a key history where every change was signed by the key before it.
  - **This device** (25): a secure connection, the browser keeping your data (with a *Keep my data* button that asks it to), and the key locked with a passphrase.
- Strong (80+), Fair (50–79) or Weak. Checks that do not apply, such as a contract address, are left out of the maximum. Without an address, only this device and your key are scored, shown as partial.
- **Read-only**: it reads the public chain (nonce, code, ETH and QUILL balance, QuillBook claims and key history) and this browser. Nothing is signed or sent.
- **CLI 0.23.0**: `quill security [0x…]` prints the same score and fixes. The browser-only checks are left out, and the key file stays locked.
- **Honest limits**, on the page: it is a checklist, not a guarantee. No ECDSA wallet is quantum-safe today. Claims made before 0.12 (a transaction to yourself) are not counted here; check them with *Check a claim*.
- New FAQ entry: What is Quantum Security?
- Tests: a full score of 100, a revealed wallet with funds and no key, a published key that is not the one on this device, a wallet-only key change, a partial score without a wallet, and a contract address (92 tests in total).

## 0.22.0 — 2026-12-08

**Quantum Seal.** Seal an answer now, open it later, and prove it was never changed.

- On the Signer page, **Quantum Seal**: write a topic (a question, a prediction, a bet with a friend), your answer (up to 280 bytes) and the time it opens. Only a commitment goes on chain: SHA3-256 of the topic, a random 32-byte salt and the answer. Nobody can read the answer until you open it, and you cannot change it afterwards.
- **Two ways to seal**: *with your key* (the commitment and opening time signed with ML-DSA-65, checked against your key history like a vouch), or *as a QUILL holder*, with a ZK holder pass made for this topic and this commitment. It proves a holder of at least 1,000,000 QUILL sealed it without saying which wallet; its nullifier allows one counted seal per holder per topic.
- **The opening code** (`qql1:…`) holds the topic, time, salt and answer. Copy it or save it as a file: without it the seal cannot be opened. Paste it in *Open a seal* to post the opening, from any wallet. An opening before the time is shown as *opened early* and is not counted.
- **Show a topic**: every seal on it, who sealed it (or *a QUILL holder*), opened answers with a tally, still sealed, opened early. A seal copied under another address, a forged signature or a second seal by the same author does not count.
- Records: one 0 ETH QuillBook record to the topic's address, tag `QQL1`. See docs/format.md.
- **CLI 0.22.0**: `quill timeseal show "<topic>"` lists the seals and opened answers (holder passes are checked on the site); `quill timeseal code <qql1:…>` reads an opening code. The CLI still never sends transactions.
- **Honest limits**, on the page and in the docs: the opening time is a promise shown to everyone, not a lock. You can open early (it is marked and not counted) or never. SHA3-256 and ML-DSA-65 are quantum-safe; the Groth16 holder pass is not.
- New FAQ entry: What is Quantum Seal?
- Tests: commitment and opening code, limits, signed seals opened on time, early and with the wrong answer, copied and forged seals, and holder seals with a real Groth16 proof, one counted per holder (88 tests in total).

## 0.21.0 — 2026-12-08

**Quantum Release.** Sign your software with post-quantum keys.

- On the Signer page, **Quantum Release**: choose the files of a release (and, if you like, a project name and version). Their SHA-256 are listed in **QUILLSUMS**, a plain text file in the `sha256sum` format, sorted by name. QUILLSUMS is signed twice on your device exactly as Witness signs a file: SLH-DSA-SHA2-128f over its SHA-256 and the time, and ML-DSA-65 over that plus the hash of the SLH-DSA signature. The proof is **QUILLSUMS.qqw**, the same .qqw format, about 25 KB.
- **Check a release**: drop QUILLSUMS, QUILLSUMS.qqw and the files together, and paste the fingerprint the project publishes. Each file shows *unchanged*, *changed* or *missing*; both signatures, the proof and the key are checked, and the chain is read for a record of it. No key needed.
- **Record on chain**: the same 0 ETH QuillBook record as Witness (3,385 bytes), to the address of QUILLSUMS, from the address that published your key. A check shows it only when the record was made with the same key and signing as the proof.
- **CLI 0.21.0**: `quill release sign <dir | files…> [--project p] [--version v]` writes QUILLSUMS and QUILLSUMS.qqw (never over existing ones); `quill release verify [dir] [--key <fingerprint>] [--chain]` checks every file and exits 1 if anything does not check out. Files not in the release are listed apart. The CLI still never sends transactions.
- **GitHub Action**: `action.yml` at the root of this repository, *Quantaquill Release Check*. It only checks a release, with four pinned `@noble` packages and no install scripts; signing stays on your own device, so no key ever goes into CI. Inputs: `path`, `key` (warned about when missing) and `chain`. See docs/release.md.
- **Honest limits**, on the page and in the docs: it proves every listed file is exactly what that key signed. It does not prove the software is safe, or who holds the key; pin the fingerprint the project publishes.
- A browser that saves QUILLSUMS as QUILLSUMS.txt is fine: the page and the CLI read either name.
- New FAQ entry: What is Quantum Release? New doc: docs/release.md.
- Tests: QUILLSUMS format and names, signed twice and checked offline, a changed, missing or extra file, an edited QUILLSUMS, a pinned key that does not match, recorded and found on chain, copied and revoked records, and the CLI signing a folder and checking it (84 tests in total).

## 0.20.0 — 2026-12-07

**Quantum Witness.** Every photo, signed twice.

- On the Signer page, **Quantum Witness**: press *Take a photo* (it opens the camera on a phone) or choose a file. The moment it reaches the page it is signed on the device, with no network and no wallet: SLH-DSA-SHA2-128f signs the photo's SHA-256 and the time (this device's clock), and ML-DSA-65 signs that plus the hash of the SLH-DSA signature, so both post-quantum signatures cover it.
- **The .qqw proof**: `"QQW1"` | header (name, size, SHA-256, time, key card) | ML-DSA-65 signature | SLH-DSA signature, about 25 KB. It checks offline with the photo alone.
- **Record on chain**: one 0 ETH QuillBook record to the file's address (0.16): `"QQW1"` || SHA-256 || time (8 bytes) || SHA-256 of the SLH-DSA signature || ML-DSA-65 signature (3,385 bytes). The SLH-DSA signature (17,088 bytes) is larger than a QuillBook record allows, so only its hash is on chain and the signature stays in the .qqw. It needs your published key. A .qqw signed earlier, here or with the CLI, can be dropped on the card and recorded as it is.
- **Check a photo**: drop the photo to see every witness record of it: who recorded it, the key that signed and how it stood at that block, the time it claims and the block time. Add the .qqw and the SLH-DSA signature is checked too, against the record and the signer's published key. A device time later than the block is flagged.
- A record copied under another address, with the time changed, or signed after the key was revoked does not count. One record per address for the same signing.
- **Honest limits**, on the page: it proves this exact file was signed by that key at the time shown and existed unchanged by the block time. It does not prove what the scene was, or that the photo came straight from a camera. The signing time comes from the signer's device; the block time is the one the chain stands behind.
- Quantum Lookup: a file or hash shows its witness records; a witness transaction names the photo and the time; address lookups count photos witnessed. Witness records are kept out of the Messages inbox.
- **CLI 0.20.0**: `quill witness <file> [proof.qqw]` checks the records (and SLH-DSA with the .qqw); `quill witness <file> --sign` signs offline and writes `<file>.qqw`. The CLI still never sends transactions.
- New FAQ entry: What is Witness?
- Tests: signed twice and checked offline, a changed photo, time or SLH-DSA signature, recorded and found by the file, SLH-DSA checked from the .qqw, key checks, copied, edited and revoked records, a device clock ahead of the block (79 tests in total).

## 0.19.0 — 2026-12-07

**Quantum Vouch.** Say who you trust, and sign it.

- On the Lookup page, **Quantum Vouch**: paste a 0x address, write a short statement (up to 280 bytes, or pick one of four presets) and your wallet sends one 0 ETH QuillBook record to that address: `"QQV1"` || 0x01 || text length (2 bytes) || UTF-8 text || ML-DSA-65 signature over the chain, both addresses and the text (3,316 + text bytes). It needs your published key. Vouches are public plain text, never sealed.
- **Lookup by address** shows its vouches, newest first: the words, who wrote them, the key that signed and how it stood at that block (*current key*, *earlier key, before they rotated*, *signed after that key was revoked*), and whether it was withdrawn. *Vouch for this address* fills in the form.
- A vouch copied under another address, with edited words, replayed onto another address, about the writer's own address, or signed after the key was revoked does not count.
- **Withdraw**: *My vouches* lists the vouches your wallet wrote, with a Withdraw button. The withdrawal is a record to the same address naming the vouch: `"QQV1"` || 0x00 || vouch transaction, signed by your key when this device has it (3,346 bytes) or by the wallet alone (37 bytes), labelled that way. Only the address that wrote a vouch can withdraw it. One vouch in force per address and subject; write a new one after withdrawing.
- Vouches are kept out of the Messages inbox and out of message counts. Transaction lookups name vouch and withdrawal records.
- **Honest limits**, on the page: a vouch proves a key signed those words about that address, not that they are true, and anyone can make many addresses.
- **CLI 0.19.0**: `quill vouches <0x…>` and `quill vouches <0x…> --by`; `quill lookup` names vouch records and mentions vouches for an address.
- New FAQ entry: What is a Vouch?
- Tests: two vouches found from either side, kept out of the inbox, text and key checks, copied, edited and replayed vouches, withdrawal by the key and by the wallet, withdrawal by someone else ignored, vouch across a rotation and after a revocation (74 tests in total).

## 0.18.0 — 2026-12-07

**Quantum Agreements.** Who still has to sign.

- On the Signer page, **Quantum Agreements**: drop a file, list the addresses that must sign (up to 32), and your wallet sends one 0 ETH QuillBook record to the file's address (0.16): `"QQA1"` || SHA-256 || number of signers (1 byte) || their addresses (20 bytes each) || ML-DSA-65 signature (3,346 + 20 per signer bytes). The signature covers the chain, your address, the hash and the exact list. It needs your published key, so anyone can check who set the list.
- Signers then **co-sign** the file as in 0.16; the card has its own *Co-sign this file* button. No new contract and no new signature type for signers.
- **Status, checked by anyone**: *2 of 3 signed* with a bar, then *Complete* once every listed address has a co-sign that counts (current key, or an earlier key not yet revoked). Co-signs from addresses not on the list are shown apart as *also signed, not on this list*.
- An agreement whose list was changed, that was copied under another address, or that was made after the creator's key was revoked is shown as *does not check out* and gets no status. One agreement per address for the same file and list.
- Quantum Lookup: a file or hash shows its agreements above the co-signers; an agreement transaction names its creator, the number of signers and the file; address lookups count agreements made.
- **CLI 0.18.0**: `quill agreement <file | hash>`; `quill lookup` names agreement records and mentions agreements for a hash.
- New FAQ entry: What is an Agreement?
- Tests: 2 of 3 then complete, signers off the list, signer list checks, published key required, changed and copied lists, agreement across a rotation and after a revocation. The fake chain used by the tests moved to `tests/chain.mjs` (69 tests in total).

## 0.17.0 — 2026-12-07

**Quantum Receipts.** Proof it arrived.

- After opening a Quantum Message, the recipient can send a **receipt**: *opened* or *agreed*. One 0 ETH QuillBook record from their address to the sender, prepared, simulated and signed in their wallet: `"QQK1"` || message transaction || SHA3-256 of the sealed message || status || ML-DSA-65 signature (3,378 bytes). The signature covers the chain, both addresses, the transaction and the exact ciphertext.
- **Sent** shows each receipt with the key that signed it, checked against the recipient's key history (0.15): their current key, or an earlier one still in force. A receipt from another address, for other contents, or signed by a revoked key is shown as not checking out.
- **Received** has *Opened* and *Agreed* buttons and shows the receipts you already sent. Receipts are public: anyone can see that you opened or agreed to a message, never what it says. Nothing is sent unless you press the button and sign.
- Quantum Lookup: a message transaction lists its receipts; a receipt transaction names its status and the message it is for. Address lookups count receipts given apart from messages.
- **CLI 0.17.0**: `quill inbox` shows receipts; `quill lookup` names co-sign and receipt records.
- New FAQ entry: What is a receipt?

## 0.16.0 — 2026-12-07

**Quantum Co-sign.** One file, many signers.

- On the Signer page, **Co-sign on chain**: drop a file, its SHA-256 is made in the browser, and your wallet sends one 0 ETH QuillBook record: `"QQS1"` || SHA-256 || ML-DSA-65 signature over the chain, your address and the hash (3,345 bytes). It needs your published key, so anyone can check it.
- Every co-sign of a file goes to the same **file address**, the last 20 bytes of keccak256("quantaquill.file/v1\n" || hash). It is nobody's wallet; it makes all co-signs of one file a single `eth_getLogs` query.
- **Who signed, and when**: the co-signers list (Signer page, and Quantum Lookup by file or hash) shows each signer, the key that made the signature and how it stood at that block: *current key*, *earlier key, before they rotated*, *signed after that key was revoked*, or *matches no key this address published*. A signature copied from another address or made for another file does not count. One co-sign per address.
- *Copy check link* opens Quantum Lookup on the file's hash.
- **CLI**: `quill cosigners <file | hash>`; `quill lookup` of a hash mentions its co-signers.
- New FAQ entry: How does Co-sign work?
- Tests (0.16 and 0.17): three signers found by hash alone, published key required, copied and forged signatures, co-sign across a rotation and after a revocation, opened and agreed receipts end to end, receipts from the wrong address or for other contents, receipts kept out of the inbox (65 tests in total).

## 0.15.0 — 2026-12-07

**Quantum Key Rotation.** Replace your key without losing trust, and revoke one you lost. No new contract: it uses QuillBook's `publishKey(bytes)` with two more record types, told apart by length and a 4-byte tag.

- **Rotate** (Keys page). A new key is made and locked with your passphrase on this device. *Publish to QuillBook* then sends two 0 ETH records, each prepared, simulated and signed in your wallet:
  1. `QQR1`: SHA3-256 of the old key card and of the new one, signed with ML-DSA-65 by the **old** key, bound to your address and the chain (3,377 bytes).
  2. The new key card with its usual proof (0.13 format).
- A new key counts as **signed over** when the key before it signed this record before it was revoked. That check rests on ML-DSA alone, so it still holds if the wallet's ECDSA key is ever broken. A key changed by the wallet alone is shown as *published by the wallet only, not signed over*.
- **Revoke**. `QQX1` with the key's hash, signed by that key when this device has it (3,346 bytes), or by the wallet alone when the key is lost (37 bytes), and labelled that way. Nothing can be sealed to a revoked key; the Messages page and `quill seal` refuse it until a new key is published.
- **Key history** in Quantum Lookup: every key an address published, newest first, with *first key*, *signed over by the key before it* or *wallet only*, and when it was revoked. Transaction lookups name rotation and revocation records.
- **Every check runs against the history.** Inbox signatures now read: the sender's *current key*, an *earlier key* (used before they rotated), a key used *after it was revoked*, or a key they *never published*.
- **Old messages and files still open.** Earlier keys are kept inside your encrypted data on this device and tried after the current key for Quantum Messages, Quantum Vault files and envelopes. Your new key has a new recovery code; the old code only brings back the old key.
- The rotation writes the data sealed to the new key before it replaces the lock, and finishes the swap on the next unlock if the browser stops in between.
- **CLI 0.15.0**: `quill history <0x…>`, key history and revocations in `quill lookup`, history-aware signer lines in `quill inbox`.
- New FAQ entry: How does Key Rotation work?
- Tests: payload sizes within the contract limit, rotate and link, wallet-only change, forged or copied rotation records, signed and wallet-only revocation, rotation after revocation, messages across a rotation, a key used after revocation (60 tests in total).

## 0.14.0 — 2026-12-06

One release with three connected tools: **Lookup** finds what an address published, **Messages** uses that to write to it, and the **CLI** does both from a terminal.

- **QuillBook** (`contracts/QuillBook.sol`), a small contract that only records events. It holds no funds, keeps no storage and has no owner, admin, token or upgrade path; sending ETH to it reverts.
  - `publishKey(bytes)` → `Key(owner, card)`, `note(bytes4, bytes32)` → `Note(by, kind, hash)`, `send(address, bytes)` → `Message(to, from, box)`.
  - Deployed once through the standard CREATE2 deployer (`0x4e59…956c`) with salt `keccak256("quantaquill.quillbook.v1")`, so it can only land at `0x9493e1b2c605d91bc9c5c58ccbd4c60f78db6c89`. Anyone can deploy it from the Lookup page: the address is simulated with `eth_call` first, then you sign.
  - Compiler input, ABI and bytecode are in `contracts/QuillBook.json` (solc 0.8.28, optimizer 200, evmVersion paris).
- **0.12 Quantum Lookup** on `/lookup`. Paste a 0x address, a file hash or a transaction hash, or drop a file (hashed in the browser). Shows the Quantaquill key an address published, its notary and claim records, and how many messages it sent and received, read with `eth_getLogs` from the public Robinhood Chain RPC in windows it accepts. Links: `/lookup#q=…`.
  - Notary and claim records are now written to QuillBook (`QQN1`, `QQC1` kinds), still 0 ETH, prepared and simulated before you sign.
  - Records made with 0.4 to 0.11 (transactions to yourself) still check by transaction hash, but do not show up by address or by file. The page says so.
- **0.13 Quantum Messages** on `/messages`.
  - Publish your key once: your key card plus an ML-DSA-65 proof that binds it to your address and chain.
  - Write to any address that published a key: the message is sealed in your browser with X-Wing (ML-KEM-768 + X25519) and AES-256-GCM, signed with ML-DSA-65, and sealed to you too. Only the ciphertext goes on chain.
  - Inbox and Sent are read from the chain and opened with your key. Each message shows whether it was signed with the key the sender published.
  - Public: who wrote to whom, when, and the size. Private: the words. Links: `/messages#to=0x…`.
- **0.14 Quantum CLI** on `/cli`: one file, `quill.mjs`, for Node.js 20 or later, built from `cli/quill.mjs` and listed in `build.json`.
  - `key new | import | show`, `sign`, `verify`, `seal --to <address or key card>`, `open`, `hash`, `lookup`, `inbox [--sent]`, `notary <file> <tx>`.
  - The same `.qqs` and `.qqf` formats as the browser. The key is a file on your machine, locked with your passphrase (scrypt + AES-256-GCM).
  - Read-only on chain: it never touches a wallet key and never sends a transaction.
- New FAQ entries: What is QuillBook? What can other people see in Quantum Messages?
- Tests: event topics and selectors, key proof bound to the address, lookup by address, hash and transaction (new and old records), RPC windows, messages end to end (only the recipient and sender can open them; the chain only sees ciphertext), a signer that does not match the published key, deploy transaction (54 tests in total).

## 0.11.0 — 2026-12-06

- **Move to a fresh address** on `/check`, the step after Quantum Safe Check (0.9) and Quantum Value at Risk (0.10): check, measure, move.
  - Each row under *Move first* gets a **Move** button (ETH) or **How to move** (BTC).
  - *Fresh address check.* The destination must have sent no transaction, have no EIP-7702 delegation and hold no contract code on all five EVM chains (Ethereum, Base, Arbitrum, Optimism, Robinhood Chain). If any chain cannot be read, the move waits. The address being moved from and burn addresses are refused.
  - *Prepare and simulate.* Everything minus the network fee, or a set amount. A plain ETH transfer on the row's chain, simulated with `eth_call` and `eth_estimateGas` on that chain's public RPC before you sign. The page shows the amount, the fee at most and what stays in the old address.
  - *You sign in your wallet.* The wallet must be on the address being moved from; the page switches it to the right chain (and adds Robinhood Chain if needed) and checks chain and account again right before sending. Quantaquill never holds a key. After the block, the result links to the chain's explorer.
  - *Bitcoin.* Quantaquill cannot sign Bitcoin, so the page gives step-by-step instructions and checks the new address: Native SegWit (bc1q…), never spent. Taproot is refused because its address is the public key.
  - ETH only: tokens on the address stay where they are. A fresh address stays hidden only until it sends.
- New FAQ entry: How does Move to a fresh address work?
- Tests: fresh-address rules (sent, contract, unread chain, burn, own address), Bitcoin rules, exact ETH amounts, fee plan, everything-minus-fee, simulation failure, wrong account or chain, send and receipt (47 tests in total).

## 0.10.0 — 2026-12-06

- **Quantum Value at Risk** on `/check`. Next to exposed or hidden, every check now shows how much sits behind each key, from real chain data. Read-only, as before.
  - Each EVM chain row shows the address's ETH balance (`eth_getBalance`, added to the same batched call as the nonce and code). Each Bitcoin row shows the confirmed balance (funded minus spent outputs, from mempool.space or blockstream.info).
  - A summary panel adds it up across all addresses: *behind an exposed key*, *behind a hidden key*, and *in smart contracts* when there is any. Native coins only (ETH, BTC), with no prices and no tokens.
  - One private key controls the same 0x address on every EVM chain. So once its public key is out on one chain, its ETH on all five counts as exposed, even on chains where it never sent. Those rows are marked *key exposed on another chain*.
  - *Move first* lists the exposed balances, largest first per coin, with the address and chain.
  - Chains that could not be read are named and left out of the totals. Unconfirmed Bitcoin on exposed addresses is noted, not added.
  - *Copy result* includes the totals and the move-first list.
- Tests: amount formatting, one key across EVM chains, contract balances kept apart, unread chains, confirmed vs unconfirmed Bitcoin, hidden keys (36 tests in total).

## 0.9.0 — 2026-12-05

- **Quantum Safe Check** (`/check`). Paste up to 10 addresses and see whether each wallet's public key is already on a public chain, from real chain data. Read-only: no wallet connect, nothing to sign.
  - 0x addresses are read on Ethereum, Base, Arbitrum, Optimism and Robinhood Chain (`eth_getTransactionCount` and `eth_getCode`, one batched call per chain). Exposed if the account has sent a transaction or has an EIP-7702 delegation (code `0xef0100…`), which it signed. Any other code is a smart contract with no key of its own.
  - Bitcoin addresses are checked against their own checksum (Base58Check, bech32, bech32m), then read from mempool.space (blockstream.info as backup). Legacy, SegWit and script addresses are exposed once coins are spent from them, a mempool spend included. Taproot (`bc1p…`) carries the public key in the address itself.
  - Each result shows the reason per chain and what to do. *Copy result* gives a plain-text summary. The page states its limits: signed messages, other chains and early P2PK coins are not covered.
- The Quantum page's Robinhood Chain check links to the new page. New FAQ entry, footer and sitemap link.
- **More menu.** Capsule, Notary, Lab, Proof, Ask and Speed move under *More* in the nav, so the main links and the key button fit on one row. All pages keep their URLs.
- Content Security Policy allows the public RPCs above.
- **Updates show up on the next load.** The service worker now fetches `app.js`, `worker.js` and `style.css` from the network first (cache only when offline), and the build adds a version tag to `app.js` and `style.css` in every page. Before, a new page could load with old cached code, so new buttons did nothing until the cache refreshed.
- Tests: address parsing and checksums for every type, EIP-7702 and contract detection, Bitcoin spend and Taproot rules, verdicts across chains with a fake network (35 tests in total).

## 0.8.0 — 2026-12-05

- **Quantum Signer** (`/sign`). Sign any file without encrypting it. The file is hashed with SHA3-256 in the browser; a small header (name, size, hash, your key card, time) is signed twice, with ML-DSA-65 and SLH-DSA, over the same SHA3-256 digest. The result is a `.qqs` file of about 25 KB to send next to the original.
- *Check a signature* needs no key and no account: drop the file and its `.qqs`. Each check is shown on its own: ML-DSA-65, SLH-DSA, same file byte for byte, and the signer's fingerprint (with the contact's name if you have their key card).
- New FAQ entry: What is the Quantum Signer? Footer and sitemap link to `/sign`.
- Tests: sign and check, one changed byte in the file, signatures without the file, tampered ML-DSA or SLH-DSA signature, swapped key card, damaged or cut-short files (29 tests in total).

## 0.7.0 — 2026-12-05

- **SLH-DSA (FIPS 205)**, hash-based signatures. Every key now has an SLH-DSA-SHA2-128f key pair, derived from the same 32-byte seed (`kdf(seed, "slh-dsa-128f", 48)`), so nothing needs to be re-created or migrated.
- **Quantum Vault files are signed twice** by default: ML-DSA-65 and SLH-DSA over the same SHA3-256 digest (file version 2, +17,088 bytes). Opening a file checks both and refuses it if either fails. Version 1 files still open. The option can be turned off per file.
- The open card shows the signer's hash key id (`H-…`) and whether it matches the key card you have for that contact.
- **Key cards** now end with the 32-byte SLH-DSA public key (3200 bytes). Fingerprints are computed over the first 3168 bytes, so they do not change, and old cards are still accepted.
- Keys page shows your hash key id. New FAQ entry: What is SLH-DSA?
- Tests: SLH-DSA roundtrip, tampered or grafted SLH-DSA signatures refused, v1 compatibility, old and new key cards.

## 0.6.0 — 2026-12-05

- **Quantum Vault** (`/vault`). Seal any file up to 200 MB in the browser, to your own key and to any contacts. A fresh AES-256-GCM key encrypts the file in 1 MiB chunks; that key is wrapped to each recipient with X-Wing (ML-KEM-768 + X25519). Each chunk's associated data binds the header, its index and a last-chunk flag, so chunks can't be reordered, dropped or cut off. The sender signs a SHA3-256 digest of the whole file with ML-DSA-65. The result is a `.qqf` file you keep anywhere; nothing is uploaded.
- *Try it* card: seals and reopens a file with a throwaway key, no account needed.
- The key page is now labelled **Keys**. The Lamport contract card on the Quantum page is now called **Hash-signature vault** (still not live).
- Tests: `node --test tests/*.test.mjs` (sealed-file roundtrip, edge sizes, multiple recipients, tamper, truncation).

## 0.5.0 — 2026-12-04

- **Post-quantum tools** (`/quantum`).
  - *Check*: reads an address's nonce and code from Robinhood Chain and says whether its public key has been revealed (it is once the address sends a transaction). Signs nothing.
  - *Claim*: the wallet signs a fixed EIP-191 message naming your Quantaquill ML-DSA-65 key (no transaction), the ML-DSA key signs the message plus that signature, and the SHA-256 of the claim is recorded in a zero-value transaction to yourself: input = `0x51514331` ("QQC1") + hash, simulated first. Claim links check both signatures and the record from the browser.
  - *Vault*: listed as not live. Nothing makes an ECDSA wallet quantum-safe; the page says so.

## 0.4.0 — 2026-12-04

- **Sealed tips** (Whisper page). Send QUILL with a private note: a plain ERC-20 transfer you sign in your wallet after the app simulates it (`eth_call` must return true, then `eth_estimateGas`). The note and the transaction proof are sealed to the contact's key; opening the link finds the matching QUILL `Transfer` in the receipt and shows whether it checks out.
- **ZK holder pass** (Holders page). Prove you hold at least 1,000,000 QUILL without showing your wallet: Groth16 membership proof over a Poseidon Merkle tree of registered holders, rebuilt from QUILL's own Transfer events. Registration is a 0-QUILL transfer to your pass key. Circuit, keys and setup in `circuits/` and `zk/` (see `zk/README.md`).
- The public RPC is retried with backoff when it rate-limits.

## 0.3.0 — 2026-12-04

- **Notary** (`/notary`). Hash a file in the browser (SHA-256) and record only the hash on Robinhood Chain in a zero-value transaction to your own address: input = `0x51514e31` ("QQN1") + the 32-byte hash. No contract and nothing to approve; the wallet signs after the app simulates the transaction (`eth_estimateGas`) and shows the network fee. Anyone can check a file later with the file and the transaction hash; the block time is the timestamp.
- Records can be kept in a private list inside the encrypted data when the key is unlocked.
- **Holders** menu item (`/holders`) opens the holder perks card directly.

## 0.2.0 — 2026-12-04

- **QUILL holder perks** (Vault page). Link a wallet by signing a plain message (EIP-191 personal_sign, no transaction, no approval). The signature is checked in the browser and the QUILL balance is read from the public Robinhood Chain RPC. Holding 1,000,000 QUILL unlocks unlimited rooms and capsules (free keys hold 5 of each), the larger Qwen3 1.7B model on GPUs with 16-bit float support, and a Holder badge on the key button.
- The wallet address and balance are stored only inside the encrypted data on the device. Encryption keys are never derived from the wallet.
- Content Security Policy now allows `https://rpc.mainnet.chain.robinhood.com` for the balance check.

## 0.1.0 — 2026-12-04

First public release. Live at https://quantaquill.com.

- **Keys**: one random 32-byte seed derives an X-Wing (ML-KEM-768 + X25519) key pair and an ML-DSA-65 key pair. Locked on the device with scrypt (N=2^17) and AES-256-GCM. Recovery code to restore.
- **Private AI**: Qwen2.5 runs in the browser (WebGPU or WebAssembly). A live meter counts network requests from Send to the last word. Answers about the app's cryptography are checked against its own FAQ before they are shown.
- **Journal**: notes encrypted at rest. On-device summarise, title, tidy and ask-your-notes.
- **Whisper**: messages sealed to every member and signed, sent as a link fragment that never reaches a web server.
- **Capsule**: sealed letters with an open date in the signed header.
- **Seal lab, envelope check, passphrase test, live connections, build check, benchmark**.
- **Reproducible build**: `dist/build.json` lists the SHA-256 of every file; the Proof page checks the running code against it.
