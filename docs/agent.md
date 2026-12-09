# Quantum Agent (0.27)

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

## CLI

```
quill agent list                       every registered agent
quill agent <0x…>                      one agent
quill receipt sign --agent <0x…> --in answer.json [--hash] [--no-text] [--out file]
quill receipt verify <file.qqr.json>
```

`--in` takes a JSON file (or `-` for stdin): `{"question":"…","answer":"…","sources":["https://…"]}`.
`--no-text` keeps only the hashes of the question and answer in the receipt, so it can be shared without
the text; whoever has the text can still check it. Signing uses your key file and passphrase, on your machine.
Registering is done on the Agent page with your wallet: prepare, simulate, then you sign.

## What a receipt proves, and what it does not

- It proves that the key the agent's address published signed this question, answer and source list, and that
  not one byte has changed since.
- It does not prove the answer is true, or that the sources say what the answer claims.
- The time is the signer's clock. It is checked against the key history (a key published later, or revoked
  earlier, does not count), but it is not anchored on chain. To anchor one, notarize the receipt file.
- Quill MCP stays read-only: it checks receipts, it cannot sign them.
