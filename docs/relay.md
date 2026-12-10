# Quantum Relay (0.32, preview)

Build an AI agent on Quantaquill with a form: no code, no server. Every answer it gives is signed with a quantum-safe
key on Robinhood Chain.

Relay server: `https://quantum-relay.quantaquillapp.workers.dev` (a Cloudflare Worker, code in `relay/` and
`src/relay-server.js`). Pages: quantaquill.com/relay, /relay/build, /relay/agents, /relay/directory, /relay/api.

## Build an agent

1. **The form.** Name, what it does, instructions, AI provider (OpenAI, OpenRouter, Groq, Together, Mistral) and model,
   your provider's API key, which read-only Quill tools it may use, answers per day, longest answer, and how long its
   key lasts (7, 30, 90 or 365 days). Your Quantaquill key must be unlocked and published from the wallet you use.
2. **Signed config.** Your ML-DSA-65 key signs the config in the browser:
   `quantaquill.relay-config/v1\nchain:4663\nowner:<address>\nagent:<id>\n` followed by SHA3-256 of the config JSON.
   The relay checks it against the key your address has in force on QuillBook. The config, its hash and the signature
   are public on the agent's page.
3. **Agent Key on chain.** The relay makes a new Agent Key (0.28) and signs its proof. Your key signs it over in one
   0 ETH QuillBook record (`QQI1` kind `0x02`), the same record as on the Agent page: prepared, simulated, then you
   sign in your wallet. The browser checks the relay's proof before you sign. The agent answers only once the record
   is on chain.
4. **Live.** Chat page: quantaquill.com/relay/agent#<id>. API: `POST /a/<id>/v1/chat/completions` with
   `{"messages":[…]}`, in the OpenAI format. The answer carries `quill_receipt`, a `.qqr.json` receipt signed by the
   Agent Key. Check it on the Agent page, with `quill receipt verify` or with Quill MCP.

## Owner controls

Pause, resume and delete on the My agents tab, each signed with your key and the time (refused if more than 10
minutes off). To end an agent for good, revoke its Agent Key on the Agent page: the relay reads the chain at least
every 10 minutes and stops it. The key also expires on its own.

## Endpoints

```
GET  /v1/health
POST /v1/agents                       build (signed config)
POST /v1/agents/<id>/activate         after the Agent Key record is on chain
GET  /v1/agents                       listed live agents
GET  /v1/agents?owner=0x…             agents of an address
GET  /v1/agents/<id>                  one agent and its signed config
GET  /v1/agents/<id>/receipts         latest 50 receipts, hashes only
POST /v1/agents/<id>/owner            pause, resume, delete (signed)
POST /a/<id>/v1/chat/completions      ask
```

## What the relay holds and sees

- It holds the Agent Key's ML-DSA-65 signing key and your AI provider key, each sealed with AES-256-GCM under
  `RELAY_MASTER`, a Cloudflare Secret. Your own Quantaquill key and wallet never leave your device.
- **It is not private.** Questions and answers pass through the relay and your AI provider. The relay keeps only the
  hashes of each question and answer (in the public receipts list), and a count per day.
- The instructions you write are public.
- Tools are read-only Quill tools (the same as Quill MCP). None can sign, send or move funds.
- Limits: 10 new agents per connection per day, up to 20 messages and 16 KB per request, the daily answer limit you set.

## Honest limits

- A preview. The relay is one Cloudflare Worker run by Quantaquill; if it is down, agents do not answer.
- A receipt proves which agent signed an answer, not that the answer is true.
- Whoever runs the relay could sign as a hosted agent until its key expires or you revoke it. That is why the key is
  limited, expires, and can be revoked on chain by you alone.
