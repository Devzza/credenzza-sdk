// credenzza core — a W3C Verifiable Credential with three additions.
//
// It is NOT a new credential format. It wraps a standard VC (Data Model 2.0):
//
//   {
//     "@context": ["https://www.w3.org/ns/credentials/v2"],
//     type: ["VerifiableCredential", ...],
//     issuer, validFrom/validUntil,
//     credentialSubject: { id, ...claims },
//     proof: { type: "DataIntegrityProof", cryptosuite, proofValue, verificationMethod },
//     // --- the three credenzza additions (top level, namespaced) ---
//     alg,        // algorithm id, named from outside (migratable: ed25519/secp256k1/ml-dsa-65)
//     nullifier,  // { id } while valid; revocation is published to a store, not rewritten here
//     recovery,   // policy: { type: "shares", m, n, holders[] } or { type: "guardians", m, guardians[] }
//     anchor      // optional: { type: "external", hash, at } — hash of the unsigned credential
//   }
//
// Revocation does NOT rewrite the credential (that would break the signature and let
// anyone "un-revoke"). Instead the credential carries a public `nullifier.id`; revoke()
// publishes { revoked:true } for that id to a store. Anyone can check it without the issuer.

import { canonicalize, sha256Hex } from './canonical.js';
import { getAlg, hasAlg, generateKey } from './alg.js';
import crypto from 'node:crypto';

export const CREDENZZA_CONTEXT = 'https://credenzza.dev/ns/v1';
const VC_V2 = 'https://www.w3.org/ns/credentials/v2';

// Fields that are part of the signed body (everything except proof and volatile metadata).
const UNSIGNED_OMIT = new Set(['proof']);

export function unsignedBody(cred) {
  const body = {};
  for (const [k, v] of Object.entries(cred)) {
    if (UNSIGNED_OMIT.has(k)) continue;
    body[k] = v;
  }
  return body;
}

export function bodyHash(cred) {
  return sha256Hex(canonicalize(unsignedBody(cred)));
}

// The nullifier id. Derived from the credential's public identity + subject so it is
// stable, public and verifiable by anyone holding the credential. It is NOT secret.
export function nullifierId(cred) {
  if (cred?.nullifier?.id) return cred.nullifier.id;
  const issuer = typeof cred.issuer === 'string' ? cred.issuer : cred.issuer?.id ?? '';
  const subject = cred.credentialSubject?.id ?? '';
  return sha256Hex(`${issuer}|${subject}|${bodyHash(cred)}`);
}

export function signPayload(cred) {
  // Sign the canonical body EXCEPT the proof itself, bound to alg. Metadata that
  // settles AFTER signing (like proof.created / proof.verificationMethod) must not
  // enter the payload, or signing and verifying would hash different bytes.
  return canonicalize({ ...unsignedBody(cred), alg: cred.alg });
}

function buildCredential(claims, holderKey, opts = {}) {
  const {
    issuer = holderKey.issuer ?? 'did:credenzza:self',
    type = ['VerifiableCredential'],
    subjectId = holderKey.subjectId ?? 'did:credenzza:unknown',
    validFrom = new Date().toISOString(),
    validUntil,
    recovery = holderKey.recovery ?? { type: 'shares', m: 2, n: 3 },
    anchor = null,
    context = [],
  } = opts;

  const types = Array.isArray(type) ? type : [type];
  if (!types.includes('VerifiableCredential')) types.unshift('VerifiableCredential');

  // The ISSUER signs the credential; the HOLDER presents it. For a self-issued
  // credential they are the same key, which is the default. When they differ, the
  // issuer key is passed as holderKey.issuerKey (or opts.issuerKey).
  const signingKey = holderKey.issuerKey ?? holderKey;
  const algId = signingKey.alg ?? holderKey.alg ?? 'ed25519';

  return {
    '@context': [VC_V2, CREDENZZA_CONTEXT, ...(Array.isArray(context) ? context : [context])],
    id: opts.id,
    type: types,
    issuer,
    validFrom,
    ...(validUntil ? { validUntil } : {}),
    credentialSubject: { id: subjectId, ...claims },
    // --- credenzza additions ---
    alg: algId,
    nullifier: { id: null, status: 'valid' },
    recovery,
    ...(anchor ? { anchor } : {}),
    // Public keys embedded so anyone can verify WITHOUT the issuer in the loop:
    //  - issuerPublicKey checks the VC signature;
    //  - holderPublicKey is who may present (rotated later via recovery).
    issuerPublicKey: signingKey.publicKeyPem ?? pubPem(signingKey),
    holderPublicKey: holderKey.publicKeyPem ?? pubPem(holderKey),
  };
}

function pubPem(key) {
  const pub = key.publicKey ?? crypto.createPublicKey(key.privateKey);
  return pub.export({ type: 'spki', format: 'pem' }).toString();
}

// issue(claims, holderKey, opts) -> signed credential
export function issue(claims, holderKey, opts = {}) {
  if (!holderKey?.privateKey) throw new Error('issue() needs a holderKey with privateKey');
  const cred = buildCredential(claims, holderKey, opts);
  const algId = cred.alg;
  const signingKey = holderKey.issuerKey ?? holderKey;

  if (!hasAlg(algId)) {
    // We still allow issuing with a registered custom alg only. Unknown at issue = refuse.
    throw new Error(`unknown algorithm: ${algId}`);
  }
  const impl = getAlg(algId);

  cred.nullifier.id = nullifierId(cred);
  cred.proof = {
    type: 'DataIntegrityProof',
    cryptosuite: algId,
    created: new Date().toISOString(),
    verificationMethod: `did:credenzza:${algId}:${signingKey.keyId ?? 'issuer'}#key`,
    proofValue: impl.sign(signPayload(cred), signingKey.privateKey),
  };
  return cred;
}

export { generateKey };
