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

## Size

```
size = 7 + L + 1180 × n + (12 + payload + 16) + 3309   bytes, before base64url
```
