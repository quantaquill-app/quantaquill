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

## Not yet done

- Independent audit.
- Forward secrecy for long conversations (each envelope uses fresh encapsulation, but a stolen seed opens past envelopes sealed to it).
