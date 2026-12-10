// Quantum Relay as a Cloudflare Worker. Bindings (see wrangler.toml):
//   RELAY_KV      a KV namespace for agents, receipts and daily counts
//   RELAY_MASTER  a Cloudflare Secret: 32 random bytes, base64url, that seals agent keys and AI keys
// Build: node relay/build.mjs   Deploy: npx wrangler deploy (from relay/)
import { relayServer } from '../src/relay-server.js';
let srv = null;
export default {
  async fetch(req, env) {
    srv ||= relayServer({ kv: env.RELAY_KV, master: env.RELAY_MASTER, origin: 'https://quantaquill.com', version: env.VERSION || '0.32.0' });
    return srv.handle(req);
  },
};
