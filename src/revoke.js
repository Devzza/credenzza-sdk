// revoke(cred, store) -> published nullifier. Anyone can verify it WITHOUT the issuer.
//
// Revocation is a separate, public act: it writes { revoked:true } for the credential's
// public nullifier.id to a store. The credential file itself is untouched — the signature
// stays valid, so a use already made (test 7) is not undone. Revocation is NOT retroactive.

import { assertStore } from './store.js';
import { nullifierId } from './credential.js';

export async function revoke(cred, store, { at = new Date().toISOString(), reason = 'revoked' } = {}) {
  const s = assertStore(store);
  if (!s) throw new Error('revoke() needs a nullifier store to publish to');
  const id = nullifierId(cred);
  const record = { revoked: true, at, reason, alg: cred.alg };
  await s.put(id, record);
  return { nullifierId: id, record };
}

// isRevoked(cred, store) -> true | false | UNKNOWN (no store)
export async function isRevoked(cred, store) {
  const s = assertStore(store);
  const id = nullifierId(cred);
  if (!s) return { revoked: 'UNKNOWN', nullifierId: id };
  const rec = await s.get(id);
  // A store with no data (e.g. noneStore) answers AMBIGUOUS -> UNKNOWN, never false.
  if (rec?.status === 'AMBIGUOUS') return { revoked: 'UNKNOWN', nullifierId: id };
  return { revoked: Boolean(rec?.revoked), nullifierId: id, at: rec?.at ?? null };
}
