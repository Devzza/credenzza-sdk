// Recovery: rotate the holder key WITHOUT the issuer.
//
// Policy (cred.recovery): one of
//   { type: 'shares',    m, n, holders: [pub...] }   Shamir m-of-n: reconstruct the seed, re-derive the key
//   { type: 'guardians', m, guardians: [{ id, publicKeyPem }] }  each guardian signs with its own key
//
// On success we emit a Recovered event (signed by the new holder key) and return the
// NEW holderKey. The credential's signature is by the ISSUER, so rotating the holder
// key does not break it — the issuer stays out of the loop.
//
// 2-of-3 works; 1 share does not.

import crypto from 'node:crypto';
import { canonicalize } from './canonical.js';
import { getAlg, importPrivateKeyPem, exportKeyPem } from './alg.js';

// ---------- Shamir secret sharing over GF(256) on the seed bytes ----------

function gfMul(a, b) {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1b;
    b >>= 1;
  }
  return p;
}

function gfInv(a) {
  if (a === 0) throw new Error('cannot invert 0');
  // a^254 = a^-1 in GF(256), computed by square-and-multiply.
  let result = 1;
  let base = a;
  let e = 254;
  while (e) {
    if (e & 1) result = gfMul(result, base);
    base = gfMul(base, base);
    e >>= 1;
  }
  return result;
}

export function split(secretBytes, m, n) {
  const shares = [];
  const coeffs = [];
  for (let row = 0; row < secretBytes.length; row++) {
    const c = [secretBytes[row]];
    for (let k = 1; k < m; k++) c.push(crypto.randomInt(1, 256));
    coeffs.push(c);
  }
  for (let x = 1; x <= n; x++) {
    const y = new Uint8Array(secretBytes.length);
    for (let row = 0; row < secretBytes.length; row++) {
      let acc = 0;
      for (let k = coeffs[row].length - 1; k >= 0; k--) acc = gfMul(acc, x) ^ coeffs[row][k];
      y[row] = acc;
    }
    shares.push({ x, y: Buffer.from(y).toString('base64') });
  }
  return shares;
}

export function reconstruct(shares) {
  if (!shares.length) throw new Error('no shares');
  const len = Buffer.from(shares[0].y, 'base64').length;
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    let secret = 0;
    for (const s of shares) {
      let num = 1;
      let den = 1;
      for (const o of shares) {
        if (o.x === s.x) continue;
        num = gfMul(num, o.x);
        den = gfMul(den, o.x ^ s.x);
      }
      secret ^= gfMul(Buffer.from(s.y, 'base64')[i], gfMul(num, gfInv(den)));
    }
    out[i] = secret;
  }
  return Buffer.from(out);
}

// ---------- holder key as a recoverable seed ----------

// A "recoverable" holder key: its private key PEM is the secret, split into n shares.
export function makeRecoverableKey(algId = 'ed25519', m = 2, n = 3, opts = {}) {
  const pem = devKeyFactory(algId).generate(); // pkcs8 PEM string
  const shares = split(Buffer.from(pem, 'utf8'), m, n);
  const guardianShares = shares.map((s) => ({ x: s.x, y: s.y }));
  return {
    alg: algId,
    m,
    n,
    // the seed itself is discarded once split (no one party holds it)
    shares: guardianShares,
    recovery: { type: 'shares', m, n, holders: guardianShares.map((s) => `share:${s.x}`) },
    ...opts,
  };
}

function devKeyFactory(algId) {
  const impl = getAlg(algId);
  return {
    generate() {
      const { privateKey } = impl.generate();
      return privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    },
  };
}

function holderKeyFromPem(algId, pem, extra = {}) {
  const impl = getAlg(algId);
  const privateKey = importPrivateKeyPem(pem);
  const publicKey = crypto.createPublicKey(privateKey);
  return { alg: algId, privateKey, publicKey, publicKeyPem: impl.exportPublic(publicKey), ...extra };
}

// recover(cred, proofOfRecovery) -> { holderKey, event }  or throws on insufficient proof
//
// proofOfRecovery for shares:    { shares: [{x,y}, ...] }  at least m distinct shares
// proofOfRecovery for guardians: { signatures: [{ id, sig }], payloadChallenge, payloadDomain, newKeyPem? }
export function recover(cred, proofOfRecovery = {}) {
  const policy = cred?.recovery;
  if (!policy?.type) throw new Error('credential has no recovery policy');

  if (policy.type === 'shares') {
    return recoverShares(cred, policy, proofOfRecovery);
  }
  if (policy.type === 'guardians') {
    return recoverGuardians(cred, policy, proofOfRecovery);
  }
  throw new Error(`unknown recovery policy: ${policy.type}`);
}

function recoverShares(cred, policy, proof) {
  const shares = proof.shares ?? [];
  const distinct = new Set(shares.map((s) => s.x));
  if (shares.length < policy.m || distinct.size < policy.m) {
    throw new Error(`recovery needs ${policy.m} distinct shares, got ${distinct.size}`);
  }
  const chosen = shares.slice(0, policy.m);
  const pem = reconstruct(chosen).toString('utf8');

  let holderKey;
  try {
    holderKey = holderKeyFromPem(cred.alg, pem);
  } catch {
    // Wrong or mismatched shares produce garbage -> not a valid key.
    throw new Error('recovered key is not a valid key (wrong shares)');
  }
  return finishRecovery(cred, holderKey, { via: 'shares', m: policy.m, n: policy.n });
}

function recoverGuardians(cred, policy, proof) {
  const payload = canonicalize({
    vp: 'credenzza-recovery/1',
    nullifierId: cred.nullifier.id,
    challenge: proof.challenge,
    domain: proof.domain ?? null,
  });
  const seen = new Set();
  for (const sig of proof.signatures ?? []) {
    const g = policy.guardians.find((x) => x.id === sig.id);
    if (!g || seen.has(g.id)) continue;
    const impl = getAlg(cred.alg);
    const pub = impl.importPublic(g.publicKeyPem);
    if (impl.verify(payload, sig.sig, pub)) seen.add(g.id);
  }
  if (seen.size < policy.m) {
    throw new Error(`recovery needs ${policy.m} guardian signatures, got ${seen.size}`);
  }
  // Guardians co-sign a NEW holder key supplied by the recovering holder.
  if (!proof.newKeyPem) throw new Error('guardian recovery must supply newKeyPem');
  const holderKey = holderKeyFromPem(cred.alg, proof.newKeyPem);
  return finishRecovery(cred, holderKey, { via: 'guardians', m: policy.m, guardians: [...seen] });
}

function finishRecovery(cred, holderKey, meta) {
  const impl = getAlg(cred.alg);
  const event = {
    type: 'Recovered',
    nullifierId: cred.nullifier.id,
    alg: cred.alg,
    at: new Date().toISOString(),
    newPublicKey: holderKey.publicKeyPem,
    meta,
  };
  // The event is signed by the NEW holder key: proof the recovered key is live.
  event.signature = impl.sign(canonicalize({ event: 'credenzza-recovered/1', ...event, signature: undefined }), holderKey.privateKey);
  return { holderKey, event };
}

export { exportKeyPem };
