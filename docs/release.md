# Sign and check releases (Quantum Release, 0.21)

Quantum Release signs the files of a software release with two post-quantum signatures, so anyone can check that what they downloaded is exactly what you published.

## What you publish

Next to your release files, two small files:

- **QUILLSUMS**: the SHA-256 of every file, in the `sha256sum` format, sorted by name.

  ```
  # Quantaquill release manifest v1 · check with: quill release verify
  # project: my-app
  # version: v1.2.0
  9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08  app-linux-x64
  60303ae22b998861bce3b28f33eec1be758a213c86c93c076dbe9f558c11c752  app.tar.gz
  ```

- **QUILLSUMS.qqw**: QUILLSUMS signed twice, in the Witness format (layout in [src/witness.js](../src/witness.js)): SLH-DSA-SHA2-128f (FIPS 205) over its SHA-256 and the time, and ML-DSA-65 (FIPS 204) over that plus the hash of the SLH-DSA signature. It carries your key card, so it checks offline.

Also publish your **key fingerprint** (`quill key show`, or the Keys page), for example in your README. People pin it when they check.

## Sign (on your own device)

On quantaquill.com/sign, under Quantum Release: choose the files, press **Sign release**, then **Save QUILLSUMS + .qqw**. Or with the CLI:

```
quill release sign dist --project my-app --version v1.2.0
```

A folder is signed with paths relative to it; files given one by one are listed by their names. Existing QUILLSUMS files are never overwritten.

Optionally, **Record on chain** on the same card: one 0 ETH QuillBook record on Robinhood Chain, the same record as Witness, from the address that published your key. The CLI never sends transactions; drop QUILLSUMS.qqw on the card instead.

## Check

On quantaquill.com/sign: drop QUILLSUMS, QUILLSUMS.qqw and the files together, paste the fingerprint. Or:

```
quill release verify dist --key XXXX-XXXX-XXXX-XXXX-XXXX
quill release verify dist --key XXXX-XXXX-XXXX-XXXX-XXXX --chain
```

`--chain` also requires a record on Robinhood Chain made with that key and signing (read from the public RPC only). The command exits 1 when anything does not check out. `sha256sum -c QUILLSUMS` also checks the hashes (it skips the `#` lines), but not the signatures.

## GitHub Actions

Check a signed release in CI. The action only checks; your key never goes into CI.

```yaml
- uses: quantaquill-app/quantaquill@v0.21.0
  with:
    path: dist                         # folder with QUILLSUMS, QUILLSUMS.qqw and the files
    key: XXXX-XXXX-XXXX-XXXX-XXXX      # your fingerprint: strongly recommended
    chain: false                       # true: also require the on-chain record
```

It sets up Node.js 22, installs four pinned `@noble` packages with no install scripts (`action/package-lock.json`), and runs `quill release verify` from this repository's own source.

## What it proves, and what it does not

- It proves every listed file is byte for byte what that key signed, and that nothing in QUILLSUMS was changed.
- It does not prove the software is safe, or who holds the key. Pin the fingerprint the project publishes, or check the address that recorded the release on chain and its key history.
- The signing time comes from the signer's device clock. A chain record adds a block time the chain stands behind.
- Without `--key`, any key's valid signature passes. The CLI and the action say so every time.
