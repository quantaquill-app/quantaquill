# Privacy policy

Quantaquill (the website quantaquill.com and the Quantaquill browser extension). Last updated 2026-12-10.

**Short version: we don't collect anything. There is no account, no analytics and no server of ours that sees your data.**

## What stays on your device

- **Your key.** It is made in your browser and stored there, locked with your passphrase (scrypt + AES-GCM). In the extension it is kept in the extension's own storage. It is never sent anywhere. Only you hold the recovery code.
- **Your notes, rooms, capsules, contacts and Vault list.** Encrypted with your key and stored in your browser.
- **Your Quantum Memory** (things you asked the AI to remember, and kept chats if you turned that on). Inside the same encrypted data, stored in your browser. It is never uploaded.
- **Files you seal or open.** Processed in your browser. They are never uploaded. Sealed files are saved wherever you choose.
- **Text you send with the right-click menu** (extension). It is only used inside the extension: opened as a sealed envelope, saved as an encrypted Journal note, or used as a Lookup search.

## What leaves your device, and only when you use a feature

- **Public blockchain nodes.** Reading Robinhood Chain (QuillBook records, keys, check-ins, Lookup) sends the address, hash or transaction you look up to the public Robinhood Chain RPC (rpc.mainnet.chain.robinhood.com). Safe Check sends the address you check to public nodes for Ethereum, Base, Arbitrum and Optimism (publicnode.com) and, for Bitcoin, mempool.space and blockstream.info. These are public services run by others; they see your IP address and the query.
- **Transactions you sign.** Records you write to QuillBook (on quantaquill.com, with your own wallet) are public on Robinhood Chain, like any transaction.
- **Private AI model files.** If you use Private AI, the model files are downloaded from Hugging Face (huggingface.co). Your questions and answers stay on your device.

## What we don't do

- No analytics, tracking, ads or cookies for tracking.
- No selling or sharing of data. We have no data to sell.
- No reading of the websites you visit. The extension has no content scripts and no access to page contents; it only receives text you choose to send with its right-click menu.

## Extension permissions

- `contextMenus`: adds the right-click menu (Open with Quantaquill, Save to Journal, Look up).
- `storage`: hands the text you picked from the right-click menu to the Journal page.
- Host access to the public blockchain nodes listed above: so the extension can read the chain.

## Contact

Questions: open an issue at https://github.com/quantaquill-app/quantaquill/issues.
