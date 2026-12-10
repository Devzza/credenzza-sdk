// credenzza-sdk — Verifiable Credential SDK a holder controls.
//
// A credential that is revocable in real time and recoverable without the issuer.
// An EXTENSION of W3C VC 2.0 (not a new format): adds alg, nullifier, recovery (+ anchor).
//
//   issue · present · verify · revoke · isRevoked · recover

export { issue, generateKey, nullifierId, bodyHash, signPayload, unsignedBody, CREDENZZA_CONTEXT } from './credential.js';
export { verify, VALID, NO_MATCH, UNKNOWN } from './verify.js';
export { present, verifyPresentation, makeChallenge } from './present.js';
export { revoke, isRevoked } from './revoke.js';
export { recover, split, reconstruct, makeRecoverableKey } from './recover.js';
export { registerAlg, hasAlg, listAlgs, getAlg, exportKeyPem, importPrivateKeyPem } from './alg.js';
export { canonicalize, sha256Hex } from './canonical.js';

// Stores (also importable from subpaths).
export { memoryStore } from '../stores/memory.js';
export { fileStore } from '../stores/file.js';
export { noneStore } from '../stores/none.js';
