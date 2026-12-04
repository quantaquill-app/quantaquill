# Security policy

Quantaquill handles keys and private notes, so security reports are welcome and taken seriously.

## Reporting a vulnerability

Please report privately through GitHub: **Security → Report a vulnerability** on this repository. Do not open a public issue for a security problem.

Useful details:

- what you found and where (file, function, page)
- steps to reproduce, or a sample envelope / key card
- what an attacker could do with it

You will get a reply within 7 days. Fixes are released as soon as they are ready, and reporters are credited in the changelog unless they ask not to be.

## Scope

In scope:

- the cryptography in `src/crypto.js` (key derivation, envelopes, signatures, passphrase lock)
- anything that lets data leave the device without the user asking (notes, prompts, AI answers, keys)
- the live site at https://quantaquill.com differing from what this repository builds

Out of scope:

- attacks that need full control of the user's unlocked device or browser
- the open date of a time capsule (enforced by the app, not by cryptography; this is documented)
- missing security headers that GitHub Pages does not let us set

## Supported versions

Only the latest release and the live site are supported.

## Status

The code has not yet been independently audited. See [docs/threat-model.md](docs/threat-model.md) for what it protects against and what it does not.
