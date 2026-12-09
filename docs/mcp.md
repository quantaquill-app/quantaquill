# Quill MCP (read-only)

`quill mcp` runs a [Model Context Protocol](https://modelcontextprotocol.io) server over stdio. An AI assistant that speaks MCP can then read Quantaquill data on Robinhood Chain: the quantum-safe key an address has in force, its key history and Quantum Guard, a Quantum Security score, notary records, co-signers, agreements, vouches and Quantum Seals, registered AI agents and their signed answer receipts.

It is **read-only by design**:

- It never opens your key file and never asks for a passphrase.
- It cannot sign anything and cannot send a transaction. There is no write tool.
- It only reads the public RPC, `rpc.mainnet.chain.robinhood.com`. Nothing else is contacted.
- Everything it writes to stdout is MCP messages; a single status line goes to stderr.

To write anything (publish a key, notarize, vouch), the person uses quantaquill.com with their own wallet: prepare, simulate, then they sign.

## Set it up

1. Install Node.js 20 or later.
2. Download [quill.mjs](https://quantaquill.com/quill.mjs). Its SHA-256 is in [build.json](https://quantaquill.com/build.json), and you can build it yourself from this repository (`npm install && node build.mjs`).
3. Add it to your MCP client. Most clients take a JSON block like this (use the full path to the file):

```json
{
  "mcpServers": {
    "quantaquill": {
      "command": "node",
      "args": ["/full/path/to/quill.mjs", "mcp"]
    }
  }
}
```

Clients with a command line usually have an add command that takes the same `node /full/path/to/quill.mjs mcp`.

To try it by hand:

```sh
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"quill_status","arguments":{}}}' | node quill.mjs mcp
```

## Tools

| Tool | Input | What it returns |
|---|---|---|
| `quill_lookup` | `query`: 0x address, file hash or transaction | Quantum Lookup: an address's key, records and message counts; every record of a hash; the records in a transaction |
| `quill_key` | `address` | The key in force (the one to seal to), its backup key, and any key change waiting under Quantum Guard |
| `quill_history` | `address`, `hash_only` (optional) | Every key, how each was linked (ML-DSA, SLH-DSA backup key, or wallet only), revocations, Quantum Guard and changes that did not count, with the reason |
| `quill_security` | `address` | Quantum Security score, 0 to 100, from the wallet and key checks. Device checks are left out: they describe the machine, not the wallet |
| `quill_notary` | `sha256`, `tx` | Whether a file (by SHA-256) is the one in a notary record |
| `quill_cosigners` | `sha256` | Who co-signed a file, each signature checked against the signer's key history |
| `quill_agreements` | `sha256` | Agreements for a file: who must sign, who has, complete or not |
| `quill_vouches` | `address`, `direction` (`for` or `by`) | Signed vouches about an address, or written by it |
| `quill_timeseal` | `topic` | Every Quantum Seal on a topic: sealed, opened, counted, and the tally |
| `quill_agent` | `address` (optional) | A registered Quantum Agent: name, link, what it does, the key that signed it, retired or not, and its agent keys (0.28): status, issued, expires, ends, signed by. With no address, every registered agent |
| `quill_receipt` | `receipt`: the receipt JSON as a string | Checks a signed answer receipt (`.qqr.json`): which agent signed it, with which key or agent key, whether that key was in force at that time, and whether the question, answer and sources are unchanged |
| `quill_status` | none | Live checks: the RPC, QuillBook code matched byte for byte with its source, the QUILL token |

Every tool is marked `readOnlyHint: true`. Each answer has a short text for the assistant and the same facts as structured JSON (`structuredContent`): times in UTC (ISO 8601), block numbers, transaction hashes and explorer links. No key bytes are returned, only fingerprints.

Files are given by their SHA-256, so the server never reads your files. `quill hash <file>` prints it.

## Trust notes

- The answers are only as good as the RPC. The tools check signatures and key histories themselves, with the same code as the site and the CLI (`src/book.js`), so a node can hide records but cannot forge a signed one.
- A key marked revoked must never be sealed to. `quill_key` says so in plain words.
- Protocol versions: 2025-06-18, 2025-03-26 and 2024-11-05. The code is `src/mcp.js`; tests are in `tests/mcp.test.mjs`.
