// present(cred, request) -> a presentation the verifier checks.
//
// We do NOT re-issue. A presentation is the credential itself plus a holder binding:
// a fresh nonce from the verifier (challenge) signed by the holder's current key.
// This is how the holder proves "I hold this and I answer THIS request, now" without
// the issuer. It also proves the key was not swapped between issue and present.

import { canonicalize } from './canonical.js';
import { getAlg } from './alg.js';
import { verify } from './verify.js';

export function makeChallenge() {
  // 128-bit nonce, hex.
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function presentationPayload(cred, request) {
  return canonicalize({
    vp: 'credenzza-presentation/1',
    nullifierId: cred.nullifier.id,
    challenge: request.challenge,
    domain: request.domain ?? null,
    disclosedClaims: request.disclose ?? null,
    at: request.at ?? null,
  });
}

export function present(cred, request, holderKey) {
  if (!request?.challenge) throw new Error('present() needs request.challenge (verifier nonce)');
  if (!holderKey?.privateKey) throw new Error('present() needs the holder privateKey');
  const impl = getAlg(cred.alg);
  if (!impl) throw new Error(`unknown algorithm: ${cred.alg}`);

  const presentation = {
    type: 'VerifiablePresentation',
    holder: cred.credentialSubject?.id,
    verifiableCredential: cred,
    proof: {
      type: 'DataIntegrityProof',
      cryptosuite: cred.alg,
      challenge: request.challenge,
      domain: request.domain ?? null,
      proofValue: impl.sign(presentationPayload(cred, request), holderKey.privateKey),
    },
  };
  return presentation;
}

// verifyPresentation(vp, request, opts) -> VALID | NO MATCH | UNKNOWN
// Checks: (a) the inner credential, (b) the holder binding to THIS challenge.
export async function verifyPresentation(vp, request, opts = {}) {
  if (!vp?.verifiableCredential) {
    return { status: 'NO MATCH', reason: 'presentation has no verifiableCredential', checks: {} };
  }
  const cred = vp.verifiableCredential;
  const inner = await verify(cred, { ...opts, holderKey: opts.holderKey ?? null });

  const holderKey = opts.holderKey ?? null;
  if (!holderKey?.publicKey && !holderKey?.publicKeyPem) {
    return { ...inner, presentation: 'unknown' };
  }
  const impl = getAlg(cred.alg);
  const pub = holderKey.publicKey ?? impl.importPublic(holderKey.publicKeyPem);
  const bound = impl.verify(presentationPayload(cred, request), vp.proof?.proofValue ?? '', pub);
  if (!bound) {
    return { status: 'NO MATCH', reason: 'holder binding does not match challenge', checks: inner.checks };
  }
  return inner;
}
