# Formats

Everything here is implemented in [`src/crypto.js`](../src/crypto.js) and covered by [`tests/crypto.test.mjs`](../tests/crypto.test.mjs).

## Key derivation

One random 32-byte **seed** is the whole identity.

```
kdf(ikm, info) = HKDF-SHA3-256(ikm, salt = "qsafe/v1", info, 32 bytes)

kem keys   = X-Wing.keygen( kdf(seed, "kem") )      public 1216 B
sig keys   = ML-DSA-65.keygen( kdf(seed, "sig") )   public 1952 B
hash keys  = SLH-DSA-SHA2-128f.keygen( kdf(seed, "slh-dsa-128f", 48 bytes) )   public 32 B (since 0.7)
notes key  = kdf(seed, "notes")                     AES-256-GCM key for the Journal
```

The seed is deliberately not derived from a wallet signature: ECDSA is not quantum-safe.

## Key card and fingerprint

```
card        = kem public key (1216 B) || sig public key (1952 B) || SLH-DSA public key (32 B)
                                                                   3200 B, base64url (3168 B before 0.7)
fingerprint = upper( hex( SHA3-256(card[0..3168]) )[0..20] ), grouped by 4    e.g. 3F2A-91C0-...
hash id     = "H-" + upper( hex( SHA3-256(SLH-DSA public key) )[0..16] ), grouped by 4
```

The fingerprint covers only the first 3168 bytes, so it is the same for old and new cards. Old 3168-byte cards are still accepted; they simply carry no SLH-DSA key.

## Passphrase lock (on-device only)

```
key  = scrypt( NFKC(passphrase), salt = 16 random bytes, N = 2^17, r = 8, p = 1, 32 B )
box  = AES-256-GCM( key, seed, aad = "seed" )
stored as { v: 1, salt, box }
```

## AEAD

AES-256-GCM, output is `nonce (12 B) || ciphertext || tag (16 B)`, with a fresh random nonce every time.

## Envelope `QS1`

```
offset  field
0       "QS1"                                   3 B
3       header length L (uint32, big-endian)    4 B
7       header JSON (UTF-8)                     L B
          { ...meta, from: b64u(sig public key), n: recipients, t: unix ms }
7+L     n recipient slots, 1180 B each:
          X-Wing ciphertext                     1120 B
          AES-256-GCM(kdf(shared secret, "wrap"), content key, aad = header)
                                                  60 B (12 nonce + 32 key + 16 tag)
...     body = AES-256-GCM(content key, JSON payload, aad = header)
end-3309  ML-DSA-65 signature over every byte before it    3309 B
```

The whole thing is base64url-encoded.

Opening:

1. Check the magic, read the header.
2. Verify the ML-DSA-65 signature with the key in `from`. Reject on failure.
3. Try each slot: decapsulate, unwrap the content key. The first that unwraps is yours.
4. Decrypt the body with the header as associated data.

Because the header is both signed and used as associated data, changing the sender, the time, the recipient count or a capsule's open date breaks the envelope.

## Signature file `QQS1` (Quantum Signer, 0.8+)

```
"QQS1" | header length (u32, big-endian) | header JSON | ML-DSA-65 signature (3309 B) | SLH-DSA-SHA2-128f signature (17088 B)
```

Header fields: `v` (1), `name`, `size` (bytes), `sha3` (hex SHA3-256 of the whole file), `card` (the signer's 3200-byte key card, base64url), `t` (ms since epoch).

Both signatures sign the same digest: `SHA3-256("quantaquill.sign/v1\n" || header bytes)`. Because the file hash and the full key card are inside the signed header, swapping the file, the name or the key card breaks both signatures.

Checking:

1. Check the magic and that the length is exactly `8 + L + 3309 + 17088`.
2. Parse the key card from the header; the fingerprint is computed from its first 3168 bytes as usual.
3. Verify ML-DSA-65 with the card's signing key and SLH-DSA with the card's hash key. Report each result separately.
4. With the original file: compare its size and SHA3-256 with the header.

A signature is valid only when both signatures check out and the file matches. It proves which key signed; compare the fingerprint once to know whose key it is.

## Quantum Seal record `QQL1` (0.22+)

Topic: UTF-8, trimmed, 1–120 bytes, matched exactly. Topic address: the last 20 bytes of keccak256("quantaquill.seal/v1\n" + topic).

Commitment: SHA3-256("quantaquill.seal/v1\n" + topic + "\n" ‖ salt (32 random bytes) ‖ answer). Answer: UTF-8, 1–280 bytes.

Each record is a QuillBook `send(topicAddress, box)`:

    seal, signed:  "QQL1" | 0x01 | opens (u64 ms, big-endian) | commitment (32) | ML-DSA-65 signature
    seal, holder:  "QQL1" | 0x02 | opens (u64 ms) | commitment (32) | pass length (u16) | ZK holder pass (JSON, at most 4096 bytes)
    opening:       "QQL1" | 0x00 | commitment (32) | salt (32) | answer length (u16) | answer

The signed message is `quantaquill.seal/v1\nchain:4663\nfrom:<address>\ntopic:<topic>\nopens:<ms>\n` followed by the commitment in hex; it is checked against the sender's key history (0.15). A holder pass must have scope `quantaquill.seal/v1:<topic>` and message `<commitment hex>:<opens>`.

A seal counts when its signature or pass checks out and it is the first by that author (address, or pass nullifier) for the topic, and the first with that commitment. An opening counts for the earliest seal with the same commitment when the commitment matches and its block time is at or after `opens`; before that it is marked early.

Opening code: `qql1:` + base64url(JSON `{v:1, topic, opens, salt, text}`). Keep it private until you open.

## Backup key records `QQE1`, `QQB1`, `QQR2` (0.24+)

Backup key: SLH-DSA-SHA2-128s (FIPS 205), seed = HKDF-SHA3-256(recovery seed, salt `qsafe/v1`, info `slh-dsa-128s-backup`, 48 bytes). Shown as `B-XXXX-XXXX-XXXX-XXXX`. Signature 7856 bytes. `SHA3(card)` is SHA3-256 of the 3200-byte key card.

All three are QuillBook `publishKey` records from the owner's address:

    endorse        "QQE1" | SHA3(card) (32) | backup public key (32) | ML-DSA-65 signature by the card's key       3377 bytes
    backup         "QQB1" | SHA3(card) (32) | backup public key (32) | SLH-DSA-128s signature by the backup key   7924 bytes
    backup rotate  "QQR2" | SHA3(old card) (32) | SHA3(new card) (32) | SLH-DSA-128s signature by the old card's backup key   7924 bytes

Signed messages, each followed by the two 32-byte fields of its record:

    quantaquill.endorse-backup/v1\nchain:4663\nowner:<address, lowercase>\n
    quantaquill.backup/v1\nchain:4663\nowner:<address>\n
    quantaquill.rotate-backup/v1\nchain:4663\nowner:<address>\n

Rules (readers enforce them; the contract stores nothing):

- A backup key counts for a card when both its endorse and backup records are on chain, after the card was published and before it was revoked. The first pair to complete wins; later ones are shown as ignored. Its time is the later of the two records.
- The endorse record is what stops someone with only the wallet from attaching a backup key of their own: it needs the card's ML-DSA key.
- A `QQR2` counts for a key change when it names the old and new card, is signed by the old card's counted backup key, comes after that backup counted, and comes before the old card was revoked.
- A key change is linked if its `QQR1` (ML-DSA) or its `QQR2` (SLH-DSA) checks out. In hash-only mode (`quill history --hash-only`), only `QQR2` links count: this is the history as it would read if ML-DSA were broken.

## Quantum Guard records `QQG1`, `QQA1`, `QQC1` (0.25+)

QuillBook `publishKey` records from the owner's address. `SHA3(card)` as above.

    guard          "QQG1" | SHA3(card) (32) | ML-DSA-65 signature by the card's key                            3345 bytes
    accept         "QQA1" | SHA3(old card) (32) | SHA3(new card) (32) | ML-DSA-65 signature by the NEW card's key   3377 bytes
    cancel         "QQC1" | SHA3(target card) (32) | 0x01 | ML-DSA-65 signature by the key in force          3346 bytes
    cancel         "QQC1" | SHA3(target card) (32) | 0x02 | SLH-DSA-128s signature by its backup key       7893 bytes

Signed messages, each followed by the 32-byte fields of its record:

    quantaquill.guard/v1\nchain:4663\nowner:<address, lowercase>\ndelay:259200\n
    quantaquill.accept/v1\nchain:4663\nowner:<address>\n
    quantaquill.cancel/v1\nchain:4663\nowner:<address>\n

Rules (readers enforce them; the contract stores nothing). Times are block times. The delay is 259200 seconds (3 days).

- Guard is on from the first `QQG1` signed by the key in force at that point. No record turns it off. Records before it are read as before 0.25.
- With Guard on, a new key card waits until its block time + 3 days. It takes effect then only if a `QQA1` naming the key in force when it was published (old) and the new card, signed by the new card's key, came after it and before that time. Otherwise it does not count (*unproven*).
- A card this address published before never counts again (*reused*). The key in force published again changes nothing.
- One change waits at a time; another key or wallet-only revoke while one waits does not count (*busy*).
- A revoke of the key in force by the wallet alone also waits 3 days. A revoke signed by the key itself, or of an older key, counts at once.
- A `QQC1` naming the waiting card (or the card a waiting revoke names), signed by the key in force (mode 1) or by its counted backup key after that backup counted (mode 2), and before the 3 days are up, stops the change (*cancelled*).
- With no key in force (it was revoked), a new key counts at once: it is the only way back.
- Readers from before 0.25 ignore these records, so for them every change still counts at once.

## Quantum Agent record `QQI1` and receipt `quill-receipt/1` (0.27+)

QuillBook `send(to, box)` from the address that published the agent's key, to the registry address
`0xe7f04d3cbeb06c7c03a39e79e423c0000c972dbb` (the last 20 bytes of `keccak256("quantaquill.agent/v1")`).

    profile   "QQI1" | 0x01 | length (u16, big-endian) | profile JSON (UTF-8) | ML-DSA-65 signature
    retire    "QQI1" | 0x00 | ML-DSA-65 signature

Profile JSON: `{"v":1,"name":"…","url":"https://…","about":"…"}`. Name up to 60 bytes, url up to 200 (https only, optional), about up to 280 (optional).

Signed messages:

    profile   quantaquill.agent/v1\nchain:4663\nowner:<address, lowercase>\n || SHA3-256(profile JSON)
    retire    quantaquill.agent-retire/v1\nchain:4663\nowner:<address>\n

Rules: a record counts only if its signature checks against a key the sender's address had in force at that block (current, or earlier and not yet revoked). The newest counted profile is the agent. A counted retire after it marks the agent retired; a later profile registers it again.

A receipt is an off-chain JSON file (`.qqr.json`), signed on the agent's machine with no transaction:

    { "v": "quill-receipt/1", "chain": 4663, "agent": "<address>", "t": <ms>, "time": "<ISO 8601>",
      "key": "<key id>", "question_sha3": "<hex>", "answer_sha3": "<hex>", "sources": ["…"],
      "question": "…", "answer": "…",        (optional: left out with --no-text)
      "sig": "<ML-DSA-65, base64url>", "sig_hash": "<SLH-DSA-SHA2-128f, base64url>" (optional) }

Both signatures cover:

    quantaquill.agent-receipt/v1\nchain:4663\nagent:<address>\nt:<ms>\nquestion:<sha3 hex>\nanswer:<sha3 hex>\nsources:<SHA3-256 hex of the sources JSON array>\n

Question up to 8000 bytes, answer up to 16000, up to 20 sources of up to 300 bytes each. A receipt checks out when the ML-DSA signature verifies under a key in the agent address's history that was published before `t` and not revoked before `t`, the question and answer text (when present) match their hashes, and `sig_hash`, when present, verifies under that key's SLH-DSA public key. From 0.28, `key` may instead be an agent key id: the signatures must then verify under an agent key the agent address issued, and `t` must fall in that agent key's window. `t` is the signer's clock: it is checked against the key history but nothing anchors it on chain.

### Agent key and revoke (0.28+)

Same registry address and sender rules.

    agent key "QQI1" | 0x02 | expires (u32, unix seconds, big-endian) | ML-DSA-65 public key (1952) | SLH-DSA public key (32)
              | owner signature (ML-DSA-65, 3309) | proof-of-possession signature by the agent key (ML-DSA-65, 3309)
    revoke    "QQI1" | 0x03 | agent key hash (32) | from (u32, unix seconds) | owner signature (ML-DSA-65, 3309)

An agent key record is 8611 bytes. Agent key hash = SHA3-256(ML-DSA public key || SLH-DSA public key). Agent key id:
`A-` and the first 16 hex digits of that hash, in groups of four, uppercase.

Signed messages (both owner signature and proof of possession sign the first):

    agent key quantaquill.agent-key/v1\nchain:4663\nowner:<address>\nexpires:<seconds>\n || agent key hash
    revoke    quantaquill.agent-key-revoke/v1\nchain:4663\nowner:<address>\nfrom:<seconds>\n || agent key hash

Rules: an agent key counts if the owner signature checks against a key the sender had in force at that block, the
proof of possession checks under the agent key, and `expires` is after the block time and at most 366 days after it.
Only the first counted record of an agent key counts. A revoke counts if its owner signature checks the same way; its
`from` is clamped to no later than the revoke's block time. The agent key is in force from its block until the
earliest of: `expires`, a counted revoke's `from`, and the revoke time of the owner key that signed it.

Agent key file (`.qqak.json`, kept off chain on the agent's machine):

    { "v": "quill-agent-key/1", "chain": 4663, "owner": "<address>", "id": "A-…", "expires": "<ISO 8601>",
      "seed": "<base64url>" }   or, locked:   "locked": { scrypt + AES-256-GCM, as the key file passphrase lock }

The seed derives the agent key exactly as a Quantaquill seed derives a key.

## Size

```
size = 7 + L + 1180 × n + (12 + payload + 16) + 3309   bytes, before base64url
```

## Release manifest `QUILLSUMS` (Quantum Release, 0.21+)

UTF-8 text, one entry per line, `\n` line ends, the `sha256sum` format:

```
# Quantaquill release manifest v1 · check with: quill release verify
# project: <optional, one line, up to 100 characters>
# version: <optional, one line, up to 100 characters>
<sha256 hex, lower case>  <file name>
```

- The first line is exactly as shown. `# project:` and `# version:` are optional and come before the entries.
- File names: relative, forward slashes, no empty, `.` or `..` parts, no control characters, up to 300 characters; `QUILLSUMS`, `QUILLSUMS.txt` and `QUILLSUMS.qqw` cannot be listed. Sorted by name (code units), each listed once, 1 to 1,000 files.
- The proof `QUILLSUMS.qqw` is a Witness proof (`QQW1`) of the QUILLSUMS bytes, with the name `QUILLSUMS`. Its on-chain record is the Witness record to the file address of SHA-256(QUILLSUMS).
