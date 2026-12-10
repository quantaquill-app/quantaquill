# Quantum Memory (0.33)

The on-device AI in Quantaquill can remember you. What it remembers is sealed to your key and stays in this browser.

## What it keeps
- **Things to remember.** Short sentences, up to 300 characters each, up to 200 of them. Add them on the Memory page, or start a Private AI message with `Remember that …` (also `Remember: …`, `Please remember …`).
- **Kept chats.** Off by default. When it is on, each Private AI chat is kept (up to 50 chats, the last 60 messages of each). Open one to continue it.

## How it is used
When you send a message, the things that share words with it are added to that message, up to five. Questions about yourself ("me", "my", "I") also get the most recent ones. This happens on your device, before the model runs. The privacy meter says how many were used. Questions about Quantaquill or cryptography use the site's FAQ instead.

## How it is stored
Memory is part of your data blob, the same one that holds your notes and capsules: AES-256-GCM with a 256-bit key derived from your Quantaquill key (`notesKey`), stored in IndexedDB in this browser. 256-bit AES is considered quantum-resistant. Your key itself is locked with your passphrase.

Nothing is uploaded and nothing goes on chain. Key rotation re-seals it with the rest of your data.

## Forgetting
Forget one thing, one chat, or everything from the Memory page. Forgetting rewrites your encrypted data without it.

## Limits
- The model is small and can be wrong. Memory gives it context; it does not make answers true.
- Anyone who unlocks your key on this device can read your memory.
- Recall is by shared words, not meaning, so a thing phrased very differently from the question may not be used.

Code: `src/memory.js`. Tests: `tests/memory.test.mjs`.
