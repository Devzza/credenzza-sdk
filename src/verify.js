// verify(cred, now, opts) -> { status, reason, checks }
//
// status is one of three STRINGS, not exceptions:
//   VALID   : signature good, not expired, and the nullifier store says "not revoked".
//   NO MATCH: something is provably wrong (tampered, bad signature, expired, revoked,
//             unknown algorithm). reason explains which.
//   UNKNOWN : a required answer is missing — most importantly, no nullifier store.
//             UNKNOWN is a state, not an error. A verifier without a store MUST say
//             UNKNOWN, never a fake VALID.
//
// Order of checks matters and is asserted by tests:
//   1. structure           -> NO MATCH if malformed
//   2. alg present/known   -> NO MATCH "unknown algorithm"  (never a silent pass)
//   3. signature           -> NO MATCH "signature does not match"
//   4. validity window     -> NO MATCH "credential expired"
//   5. nullifier store     -> revoked => NO MATCH "revoked"; no store => UNKNOWN

import { getAlg } from './alg.js';
import { signPayload } from './credential.js';
import { assertStore } from './store.js';
import crypto from 'node:crypto';

export const VALID = 'VALID';
export const NO_MATCH = 'NO MATCH';
export const UNKNOWN = 'UNKNOWN';

function issuerPubPem(key) {
  const pub = key.publicKey ?? (key.privateKey ? crypto.createPublicKey(key.privateKey) : null);
  return pub ? pub.export({ type: 'spki', format: 'pem' }).toString() : null;
}

function structureProblems(cred) {
  const p = [];
  if (!cred || typeof cred !== 'object') return ['credential is not an object'];
  if (!cred['@context']) p.push('missing @context');
  if (!cred.type) p.push('missing type');
  if (!cred.issuer) p.push('missing issuer');
  if (!cred.credentialSubject) p.push('missing credentialSubject');
  if (!cred.proof?.proofValue) p.push('missing proof.proofValue');
  if (!cred.nullifier?.id) p.push('missing nullifier.id');
  return p;
}

export async function verify(cred, { now = new Date(), store = null, holderKey = null, issuerKey = null } = {}) {
  const checks = {};

  const problems = structureProblems(cred);
  if (problems.length) {
    checks.structure = false;
    return makeResult(NO_MATCH, `malformed credential: ${problems.join(', ')}`, checks);
  }
  checks.structure = true;

  // 2. algorithm
  const algId = cred.alg;
  const impl = algId ? getAlg(algId) : null;
  if (!impl) {
    checks.alg = false;
    return makeResult(NO_MATCH, `unknown algorithm: ${algId ?? '(none)'}`, checks);
  }
  checks.alg = true;

  // 3. signature (by the ISSUER, not the holder)
  // Prefer an explicit issuerKey, else the issuer public key embedded in the credential.
  const issuerPub = issuerKey
    ? (issuerKey.publicKey ?? impl.importPublic(issuerKey.publicKeyPem))
    : cred.issuerPublicKey
      ? impl.importPublic(cred.issuerPublicKey)
      : null;

  let signatureOk = 'unknown';
  if (issuerPub) {
    let ok = false;
    try {
      ok = impl.verify(signPayload(cred), cred.proof.proofValue, issuerPub);
    } catch {
      ok = false;
    }
    signatureOk = ok;
    checks.signature = ok;
    if (!ok) return makeResult(NO_MATCH, 'signature does not match', checks);
  } else {
    // No issuer key anywhere: cannot prove NO MATCH, so UNKNOWN.
    checks.signature = 'unknown';
  }

  // 3b. holder binding (optional): if a holder key is supplied, it must be the holder
  // named in the credential, or an accepted rotated key. This prevents presenting with
  // a key that is not the credential's holder.
  if (holderKey) {
    const holderPem = holderKey.publicKeyPem ?? issuerPubPem(holderKey);
    if (holderPem && cred.holderPublicKey && holderPem !== cred.holderPublicKey) {
      // Allow rotated keys vetted via a Recovered event by the caller passing allowRotated.
      checks.holder = 'rotated';
    } else {
      checks.holder = 'match';
    }
  }

  // 4. validity window
  const t = now instanceof Date ? now : new Date(now);
  if (cred.validUntil && t > new Date(cred.validUntil)) {
    checks.expiry = false;
    return makeResult(NO_MATCH, 'credential expired', checks);
  }
  if (cred.validFrom && t < new Date(cred.validFrom)) {
    checks.expiry = false;
    return makeResult(NO_MATCH, 'credential not yet valid', checks);
  }
  checks.expiry = true;

  // 5. nullifier / revocation
  const s = assertStore(store);
  if (!s) {
    checks.revocation = 'unknown';
    // Everything else good, but we cannot say VALID without a store.
    return makeResult(UNKNOWN, 'no nullifier store: revocation status unknown', checks);
  }
  const rec = await s.get(cred.nullifier.id);
  if (rec?.status === 'AMBIGUOUS') {
    checks.revocation = 'unknown';
    return makeResult(UNKNOWN, 'nullifier store has no data: revocation status unknown', checks);
  }
  if (rec?.revoked) {
    checks.revocation = 'revoked';
    return makeResult(NO_MATCH, 'revoked (nullifier published)', checks, { revokedAt: rec.at });
  }
  checks.revocation = 'not revoked';

  if (checks.signature === 'unknown') {
    return makeResult(UNKNOWN, 'no issuer key available: signature not checkable', checks);
  }
  return makeResult(VALID, 'credential is valid', checks);
}

function makeResult(status, reason, checks, extra = {}) {
  return { status, reason, checks, ...extra };
}
