# Quantum Agent (0.27) and Agent Key (0.28)

Give an AI agent a quantum-safe identity, and sign every answer it gives.

## What it is

1. **Register.** The address that published your Quantaquill key sends one 0 ETH QuillBook record: the agent's
   name, an optional link and what it does, signed with your ML-DSA-65 key. Update it the same way; retire it
   with one more record.
2. **Sign answers.** For each answer, your agent makes a receipt on its own machine, with no transaction and no
   fee: which agent answered, when, the SHA3-256 of the question, the answer and the sources it cited, signed with
   ML-DSA-65, and with SLH-DSA too if you ask for it (`--hash`).
3. **Anyone checks.** On the Agent page, with `quill receipt verify`, or with the `quill_receipt` MCP tool. The
   key must be one the agent's address published on QuillBook, in force at the receipt's time, and the question,
   answer and sources must be unchanged.

The record format is in [format.md](format.md).

## Agent Key (0.28)

Your agent never needs your own Quantaquill key. Give it an Agent Key instead:

1. **Issue.** On the Agent page (or with your wallet), a new ML-DSA-65 and SLH-DSA key is made on your device. Your
   own key signs it over in one 0 ETH QuillBook record (`QQI1` kind `0x02`) from the address that published your
   key. The agent key also signs the record itself, so nobody can publish a key they do not hold.
2. **It expires.** You choose 7, 30, 90 or 365 days (at most 366 days after the block). After that, its receipts
   no longer check out.
3. **Revoke it** at any time with one more record (kind `0x03`), from now or from an earlier time you choose:
   receipts dated from that time on no longer check out. Revoking your own key also ends every agent key it signed.
4. **The key file** (`.qqak.json`) is shown for download once. Lock it with a passphrase. Keep it only on the
   machine where your agent runs: anyone with the file can sign receipts as your agent until it expires or you
   revoke it.

A receipt signed with an agent key carries the agent key id (`A-XXXX-XXXX-XXXX-XXXX`) in `key`. It checks out only
if your address issued that agent key, with a key in force at that block, and the receipt's time is after the
issue and before the key expired, was revoked, or its signing key was revoked.

## CLI

```
quill agent list                       every registered agent
quill agent <0x…>                      one agent
quill receipt sign --agent <0x…> --in answer.json [--hash] [--no-text] [--out file]
quill receipt sign --agent-key key.qqak.json --in answer.json [--hash] [--no-text] [--out file]
quill receipt verify <file.qqr.json>
quill agent keys <0x…>                 agent keys an address issued: active, expired or revoked
```

With `--agent-key`, the passphrase of a locked key file is read from `QUILL_AGENT_PASSPHRASE`, or asked for.
`--agent` is not needed: the file names the owner. An expired key is refused.

`--in` takes a JSON file (or `-` for stdin): `{"question":"…","answer":"…","sources":["https://…"]}`.
`--no-text` keeps only the hashes of the question and answer in the receipt, so it can be shared without
the text; whoever has the text can still check it. Signing uses your key file and passphrase, on your machine.
Registering, issuing and revoking agent keys are done on the Agent page with your wallet: prepare, simulate,
then you sign.

## What a receipt proves, and what it does not

- It proves that the key the agent's address published signed this question, answer and source list, and that
  not one byte has changed since.
- It does not prove the answer is true, or that the sources say what the answer claims.
- The time is the signer's clock. It is checked against the key history (a key published later, or revoked
  earlier, does not count), but it is not anchored on chain. To anchor one, notarize the receipt file.
- Someone who steals an agent key file can also pick the time on a receipt. Revoke from a time before the theft,
  and notarize receipts that matter, so their time is anchored on chain.
- Quill MCP stays read-only: it checks receipts, it cannot sign them.
