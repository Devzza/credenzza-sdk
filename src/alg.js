// Algorithm registry. The `alg` field names the signing algorithm *from outside*
// the credential, so the same credential format can migrate (e.g. ed25519 -> ml-dsa-65)
// without changing the data model.
//
// Unknown alg is NEVER a silent pass: verify() returns NO MATCH / "unknown algorithm".
//
// Implemented with Node's built-in crypto (no external deps):
//   ed25519  : EdDSA over ed25519                  (JSON Web Algorithm "EdDSA")
//   secp256k1: ECDSA P-256? no — secp256k1         (JWK crv "secp256k1")
//   ml-dsa-* : post-quantum, reserved. Not present in Node today; registering it
//              means providing { sign, verify }, which the registry accepts.

import crypto from 'node:crypto';

function ed25519Keys() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  return { privateKey, publicKey };
}

function secp256k1Keys() {
  // Node exposes secp256k1 via 'ec' key pairs.
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  return { privateKey, publicKey };
}

const registry = new Map();

function register(id, impl) {
  registry.set(id, Object.freeze({ id, ...impl }));
}

register('ed25519', {
  keyType: 'ed25519',
  generate: ed25519Keys,
  exportPublic: (pub) => pub.export({ type: 'spki', format: 'pem' }).toString(),
  importPublic: (pem) => crypto.createPublicKey(pem),
  sign: (data, priv) => crypto.sign(null, Buffer.from(data), priv).toString('base64url'),
  verify: (data, sig, pub) => crypto.verify(null, Buffer.from(data), pub, Buffer.from(sig, 'base64url')),
});

register('secp256k1', {
  keyType: 'secp256k1',
  generate: secp256k1Keys,
  exportPublic: (pub) => pub.export({ type: 'spki', format: 'pem' }).toString(),
  importPublic: (pem) => crypto.createPublicKey(pem),
  sign: (data, priv) =>
    crypto.sign('sha256', Buffer.from(data), { key: priv, dsaEncoding: 'ieee-p1363' }).toString('base64url'),
  verify: (data, sig, pub) =>
    crypto.verify('sha256', Buffer.from(data), { key: pub, dsaEncoding: 'ieee-p1363' }, Buffer.from(sig, 'base64url')),
});

export function hasAlg(id) {
  return registry.has(id);
}

export function getAlg(id) {
  return registry.get(id) ?? null;
}

export function listAlgs() {
  return [...registry.keys()];
}

// Allow callers to plug a post-quantum (or experimental) algorithm in.
// impl must provide: generate(), exportPublic(), importPublic(), sign(data, priv), verify(data, sig, pub).
export function registerAlg(id, impl) {
  register(id, impl);
}

export function generateKey(algId = 'ed25519') {
  const impl = getAlg(algId);
  if (!impl) throw new Error(`unknown algorithm: ${algId}`);
  const { privateKey, publicKey } = impl.generate();
  return {
    alg: algId,
    privateKey,
    publicKey,
    publicKeyPem: impl.exportPublic(publicKey),
  };
}

export function exportKeyPem(privateKey) {
  return privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
}

export function importPrivateKeyPem(pem) {
  return crypto.createPrivateKey(pem);
}
