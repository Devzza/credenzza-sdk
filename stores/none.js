// A store that knows nothing. The verifier with no store.
//
// It has no revocation data, so it must never claim "not revoked". It answers
// { status: 'AMBIGUOUS' }. verify()/isRevoked() map that to UNKNOWN.
// This is the explicit "no store" case from the brief: UNKNOWN is a state, not an error.

export function noneStore() {
  const aware = { status: 'AMBIGUOUS', reason: 'no nullifier data available' };
  return {
    kind: 'none',
    async get() {
      return { ...aware };
    },
    async put() {
      throw new Error('noneStore is read-only: cannot publish a nullifier');
    },
    async has() {
      return false;
    },
  };
}
