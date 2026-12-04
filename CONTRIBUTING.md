# Contributing

Thanks for taking a look. Bug reports, questions and small fixes are all welcome.

## Run it locally

```bash
npm ci --onnxruntime-node-install-cuda=skip
npm test
npm run build
npx serve dist
```

Node 22 or newer.

## Ground rules

- **Nothing leaves the device.** No analytics, no tracking, no third-party calls except the one-time model download from Hugging Face. A change that adds a network request will not be merged.
- **Crypto changes need tests.** Anything in `src/crypto.js` comes with a test in `tests/crypto.test.mjs`. Do not change the envelope format without bumping the `QS1` magic.
- **Only audited libraries.** Cryptography comes from the `@noble` packages. No hand-written primitives.
- **Honest wording.** Describe what the code does, not more. If something is enforced by the app rather than by cryptography, say so.

## Pull requests

1. Open an issue first for anything larger than a small fix.
2. Keep the change focused.
3. `npm test` and `npm run build` must pass. CI runs both.

Security problems: please follow [SECURITY.md](SECURITY.md) instead of opening an issue.
