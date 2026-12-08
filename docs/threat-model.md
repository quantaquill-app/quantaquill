# Threat model

## What Quantaquill protects

| Threat | Protection |
|---|---|
| Someone records your messages today and decrypts them later with a quantum computer ("harvest now, decrypt later") | Content keys are wrapped with X-Wing: ML-KEM-768 (FIPS 203) combined with X25519. Breaking it needs both a lattice break and a classical break. |
| A forged or altered message | Every envelope is signed with ML-DSA-65 (FIPS 204). One changed byte fails the check. |
| A server reading your notes or chats | There is no server. Notes are encrypted on the device. Messages travel in the `#` part of a link, which browsers never send to a web server. |
| An AI provider reading your prompts | The model runs in your browser. The Private AI page counts network requests while it answers so you can see it is zero. |
| Someone with your device file but not your passphrase | The seed is locked with scrypt (N=2^17) and AES-256-GCM. |
| The live site running different code from this repository | Reproducible build plus `build.json`; the Proof page hashes the running code and compares. |

## What it does not protect

- **A compromised device.** Malware or a malicious browser extension on an unlocked device can read what you read.
- **Metadata in the channel you use.** The app that carries a link (chat, email) can see that you sent something, when, and to whom.
- **Capsule open dates.** The date is signed, but enforced by the app. Someone with the right key and modified code could open it early.
- **Lost recovery codes.** There is nothing to recover from. That is the cost of having no server.
- **The model download.** Weights come from Hugging Face once and are cached. That request reveals that you use the AI, not what you ask it.
- **AI mistakes.** Small on-device models can be wrong. Crypto answers are checked against the app's own FAQ; other answers are not.

- **A backup key you never added.** The hash-based backup key (0.24) only helps for keys that have one on chain before a break. Key changes made without it rest on ML-DSA-65 alone.
- **Wallet-only key changes if ML-DSA is broken.** A backup key proves key changes signed with it. It does not stop someone holding your wallet from publishing a new key; readers then see a key change with no valid link.
- **Quantum Guard and older apps.** Guard (0.25) is checked by readers, not by the contract. Apps and CLIs from before 0.25 ignore Guard records, so to them a new key still counts at once. Guard also cannot stop someone with your wallet *and* your key in force: they can cancel your changes and sign their own.
- **Guard needs you to look.** A change you did not make is only stopped if you, or your backup key, cancel it within 3 days. The Keys page and Quantum Security flag it, but nothing notifies you.
- **The Status page.** It reports what your browser found at that moment. It keeps no history and cannot tell you about outages it did not see.

## Not yet done

- Independent audit.
- Forward secrecy for long conversations (each envelope uses fresh encapsulation, but a stolen seed opens past envelopes sealed to it).
