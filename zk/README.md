# ZK holder pass

Prove you hold at least 1,000,000 QUILL without revealing which wallet is yours.

| File | What it is |
|---|---|
| `../circuits/quillpass.circom` | The circuit: Poseidon pass key, Merkle membership (depth 16), nullifier per purpose. 9,772 constraints. |
| `quillpass.r1cs` | Compiled constraints |
| `quillpass.wasm` | Witness generator, used in the browser |
| `quillpass.zkey` | Groth16 proving key |
| `quillpass.vkey.json` | Verification key |
| `beacon.txt` | Robinhood Chain block number and hash used as the final beacon |

## How it works

- **Pass secret**: `sha256("quantaquill.pass/v1" ‖ keccak256(signature)) mod p`, where the signature is your wallet's signature of a fixed message. It stays in the browser.
- **Pass key**: the low 160 bits of `Poseidon(secret)`. You register by sending **0 QUILL** to that value used as an address. Nothing moves; the token's own `Transfer` event publishes the key. No contract of ours is involved.
- **Holder group** at block B, rebuilt by anyone from QUILL `Transfer` events (from the mint block, 129,718,603): every wallet that sent a 0-QUILL transfer (its latest key counts) and held at least 1,000,000 QUILL at B, ordered by first registration, as leaves of a Poseidon Merkle tree of depth 16 with zero leaves.
- **Proof** (Groth16, BN254): the pass key is a leaf of the tree with root R. Public signals: `root, nullifier, scope, message`, with `scope` and `message` = `keccak256(text) mod p` and `nullifier = Poseidon(secret, scope)`.
- **Check**: rebuild the group at B, compare the root, verify the proof. The check shows the group size: privacy depends on how many holders registered.

## Trusted setup

- Phase 1: Perpetual Powers of Tau `ppot_0080_14.ptau` (PSE), sha256 `3ca1149e9349b22b0ee0649399cfb787677129b7b1189d1899fc0d615d9583db`.
- Phase 2: one Quantaquill contribution, then a beacon with the hash of Robinhood Chain block 129,800,800 (`beacon.txt`, 2^10 iterations).

```bash
npx circom2 circuits/quillpass.circom --r1cs --wasm -o zk
npx snarkjs zkey verify zk/quillpass.r1cs ppot_0080_14.ptau zk/quillpass.zkey
```

## Limits

- Groth16 on BN254 is not quantum-safe. The pass proves holding today; it is not part of Quantaquill's post-quantum encryption.
- Registering is public: it links a wallet to a pass key, but not to any pass made with it.
- A 0-QUILL transfer from a holder for any other reason would also count as a registration (with a key nobody can use), so the group size is an upper bound.
- Not yet independently audited.
