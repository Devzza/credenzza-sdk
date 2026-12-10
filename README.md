# credenzza-sdk

A W3C Verifiable Credential that the **holder** controls: **revocable in real time**
and **recoverable without the issuer**.

credenzza is an *extension* of the existing VC stack, not a new credential format. It
takes the W3C VC Data Model 2.0 object — `@context`, `type`, `issuer`, `credentialSubject`,
`proof` — and adds three fields on top:

| field | what it adds |
|---|---|
| `nullifier` | a public revocation id. `revoke()` publishes it to a pluggable store; anyone can check it **without the issuer**. |
| `recovery` | a policy (`2-of-3` shares, or `m-of-n` social guardians) to **rotate the holder key** without the issuer. |
| `alg` | the signing algorithm, **named from outside** the credential, so it can migrate (ed25519 → secp256k1 → post-quantum). |

Plus an optional `anchor` (external hash + timestamp) to prove existence without content.

> **Not quantum-safe today.** `alg` names the algorithm from outside so a credential can migrate to post-quantum signatures; the default (`ed25519`) is not post-quantum.
>
> **Revocation is not retroactive.** A use already made stands; revoking stops future verification only.

## What it is / is not

- **It is** a credential: "this certifies that X is/has Y", signed, verifiable, held by the holder.
- **It is not** an NFT (a separate object primitive; they compose).
- **It is not** an identity provider. It verifies credentials; it does not own them.

## The verbs

```js
issue(claims, holderKey, opts)      // issuer signs a VC; embeds issuer + holder public keys
present(cred, request, holderKey)   // holder answers a verifier challenge (nonce) — no re-issue
verify(cred, {store, holderKey})    // -> VALID | NO MATCH | UNKNOWN
revoke(cred, store)                 // publish the nullifier (anyone can see it)
isRevoked(cred, store)              // true | false | UNKNOWN (no store)
recover(cred, proofOfRecovery)      // rotate the holder key; emit a Recovered event
```

`verify` returns one of three states — **`UNKNOWN` is a state, not an error**. A verifier
with no nullifier store must say `UNKNOWN`, never a fake `VALID`.

## Install / use

Local-first. No hosting, no chain required. Node ≥ 20, zero runtime dependencies
(uses `node:crypto`, `node:fs`).

```bash
npm install           # nothing to fetch: no deps
npm test              # the seven proofs + unit coverage
npm run demo          # issue -> verify -> revoke -> NO MATCH -> recover -> VALID
```

To use it in another project (not on npm yet): `npm install github:Devzza/credenzza-sdk`.

```js
import { issue, verify, revoke, recover, generateKey, memoryStore } from 'credenzza-sdk';

const holder = generateKey('ed25519');
const cred = issue({ seat: 'B12' }, holder);
const store = memoryStore();

await verify(cred, { store, holderKey: holder });  // VALID
await revoke(cred, store);
await verify(cred, { store, holderKey: holder });  // NO MATCH (revoked)
await verify(cred, { holderKey: holder });          // UNKNOWN (no store)
```

## Nullifier stores (pluggable)

A store is any object with `async get(id)` and `async put(id, record)`. A record is
`{ revoked: boolean, at, reason }`. A store that has no data must return
`{ status: 'AMBIGUOUS' }` so callers map it to `UNKNOWN`.

- `memoryStore()` — tests, single process.
- `fileStore(path)` — local-first default; one JSON file, atomic writes.
- `noneStore()` — the "no store" verifier: always `UNKNOWN`.
- Bring your own: on-chain, HTTP, an index — anything implementing the two methods.

## Verification order (`verify`)

1. **structure** → `NO MATCH` if malformed
2. **alg** present and known → `NO MATCH` `"unknown algorithm"` (never a silent pass)
3. **signature** by the issuer (embedded `issuerPublicKey`, or a passed `issuerKey`) → `NO MATCH`
4. **holder binding** — a supplied `holderKey` must be the credential's holder (or a rotated key)
5. **validity window** → `NO MATCH` if expired / not yet valid
6. **nullifier store** → revoked ⇒ `NO MATCH`; **no store ⇒ `UNKNOWN`**

## Recovery

- **Shares (Shamir 2-of-3)**: the holder key's seed is split; `recover()` reconstructs it
  from `m` shares. `m-1` shares are refused. The credential is untouched (the issuer
  signed it), so the recovered key verifies again.
- **Guardians (m-of-n)**: guardians co-sign a challenge plus a *new* holder key; `recover()`
  returns the rotated key and a signed `Recovered` event.

## What is adopted vs. what credenzza adds

Adopted from the VC ecosystem: the **W3C VC Data Model 2.0** object shape, `DataIntegrityProof`
and `cryptosuite`, `did:` identifiers, **JCS (RFC 8785)** canonicalisation for byte-stable
offline signing, and standard **Ed25519 / secp256k1** signatures via `node:crypto`. Revocation
borrows the public-nullifier idea from BBS/accumulator designs but keeps it trivially checkable.

credenzza adds: a public **nullifier** checked without the issuer, issuer-free **recovery**
(2-of-3 shares / social guardians), and an **algorithm seam** (`alg`) for migration.

## License

AGPL-3.0-or-later. See [LICENSE](./LICENSE).
