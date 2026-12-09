# Quill API (read-only JSON)

QuillBook as plain JSON files on the site, for AI agents and scripts that can only read web pages. It is the
same code as [Quill MCP](mcp.md), run for every address and file on QuillBook and saved as static files.

- No server, no key, no account. Nothing here can sign or send anything.
- Rebuilt about every hour by the Pages workflow (`scripts/api-snapshot.mjs`). Each file says when (`snapshot`)
  and at which block (`block`) it was made.

## Files

| GET | What it has |
|---|---|
| `https://quantaquill.com/api/index.json` | Every address and file on QuillBook, with a one-line summary and its link |
| `https://quantaquill.com/api/address/<0x address>.json` | Its quantum-safe key, key history and Quantum Guard, Quantum Security score, vouches for and by it, its registered agent if any and its agent keys (0.28), records |
| `https://quantaquill.com/api/file/<sha256>.json` | Notary and claim records of the file, co-signers, agreements |
| `https://quantaquill.com/api/agents.json` | Every registered Quantum Agent (0.27): address, name, link, what it does, retired or not |
| `https://quantaquill.com/api/status.json` | Live chain checks: RPC, QuillBook bytecode, QUILL token |

Addresses are lowercase. File hashes are 64 lowercase hex characters, no `0x`. A 404 means that address or file
had no record on QuillBook when the snapshot was made.

Each section is `{ "text": "...", "data": { ... } }`, the same as the MCP tools, or `{ "error": "..." }`.
Times are UTC.

## Limits

- It is a snapshot, up to about an hour old. For a live check, use the site or `quill mcp`.
- Only addresses and files that are on QuillBook are listed. A Quantum Security score for any other wallet needs
  a live check on the site.
- Quantum Seal topics are not listed: QuillBook stores only a hash of the topic.

## Run it yourself

```
node scripts/api-snapshot.mjs out/api
```

Receipts are files the agent hands out, so they are not in the snapshot. Check one with `quill receipt verify`,
the `quill_receipt` MCP tool or the Agent page.
