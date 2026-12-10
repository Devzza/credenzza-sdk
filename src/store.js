// Nullifier stores. A store maps a credential's nullifier id -> status.
//
// Contract (all async):
//   get(nullifierId) -> null | { revoked: boolean, at?: string, reason?: string }
//   put(nullifierId, record) -> void
//   has(nullifierId) -> boolean (optional; defaults to get() !== null)
//
// The store is pluggable: memory (tests/demo), file (local-first default), none
// (a verifier with no store), or any object implementing the contract (on-chain, HTTP...).
//
// IMPORTANT: a verifier WITHOUT a store must answer UNKNOWN, never VALID. See verify.js.

export function assertStore(store) {
  if (store == null) return null;
  for (const fn of ['get', 'put']) {
    if (typeof store[fn] !== 'function') {
      throw new TypeError(`nullifier store is missing ${fn}()`);
    }
  }
  return store;
}
