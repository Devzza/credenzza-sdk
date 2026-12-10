// credenzza-sdk tests — the seven proofs from the brief, plus unit coverage.
//
// Deliberately dependency-free: node:test, node:assert, node:crypto only.
// Guardian keys and signatures are built with plain crypto to avoid importing the
// SDK from a second module graph (the package is exercised via its index entry only).
// Run: npm test

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';

import {
  issue, generateKey,
  verify, VALID, NO_MATCH, UNKNOWN,
  present, verifyPresentation, makeChallenge,
  revoke, isRevoked,
  recover, split, reconstruct, makeRecoverableKey, registerAlg, listAlgs,
  canonicalize, sha256Hex, importPrivateKeyPem,
  memoryStore, fileStore, noneStore,
} from '../src/index.js';

const HOLDER_ID = 'did:credenzza:alice';

// A plain holder identity (private key + what the issuer attests about it).
function makeHolder(alg = 'ed25519', pem = null) {
  // When a PEM is supplied we import it (ed25519 or secp256k1); otherwise we generate.
  const kp = pem
    ? (() => { const privateKey = importPrivateKeyPem(pem); return { privateKey, publicKey: crypto.createPublicKey(privateKey) }; })()
    : (alg === 'ed25519' ? crypto.generateKeyPairSync('ed25519') : crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' }));
  return {
    alg,
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    publicKeyPem: kp.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    subjectId: HOLDER_ID,
    issuer: 'did:credenzza:issuer',
  };
}

const alice = () => makeHolder('ed25519');

function ticket(holder, extra = {}) {
  return issue(
    { seat: 'B12', event: 'credenzza-summit', admission: 'general', ...extra },
    holder,
    { type: ['CredentialOfRight', 'EventTicket'], validUntil: '2030-01-01T00:00:00.000Z' },
  );
}

function guardianSign(guardian, payload) {
  return crypto.sign(null, Buffer.from(payload), guardian.privateKey).toString('base64url');
}

// ---------------------------------------------------------------- 1. VALID
test('1. a well-formed VC verifies VALID', async () => {
  const holder = alice();
  const store = memoryStore();
  const cred = ticket(holder);
  const r = await verify(cred, { store, holderKey: holder });
  assert.equal(r.status, VALID, r.reason);
  assert.equal(r.checks.signature, true);
  assert.equal(r.checks.revocation, 'not revoked');

  // The object is a standard VC plus the additions.
  assert.deepEqual(cred.type, ['VerifiableCredential', 'CredentialOfRight', 'EventTicket']);
  assert.equal(cred.alg, 'ed25519');
  assert.ok(cred.nullifier.id);
  assert.ok(cred.recovery);
  assert.equal(cred.proof.cryptosuite, 'ed25519');
});

// ---------------------------------------------------------------- 2. tampered
test('2. a tampered claim -> NO MATCH', async () => {
  const holder = alice();
  const store = memoryStore();
  const cred = ticket(holder);
  const tampered = structuredClone(cred);
  tampered.credentialSubject.seat = 'A1'; // VIP, please
  const r = await verify(tampered, { store, holderKey: holder });
  assert.equal(r.status, NO_MATCH);
  assert.match(r.reason, /signature does not match/);
});

// ---------------------------------------------------------------- 3. revoked
test('3. after revoke, isRevoked -> true; verify -> NO MATCH', async () => {
  const holder = alice();
  const store = memoryStore();
  const cred = ticket(holder);

  assert.equal((await verify(cred, { store, holderKey: holder })).status, VALID);

  const out = await revoke(cred, store);
  assert.equal(out.nullifierId, cred.nullifier.id);

  assert.equal((await isRevoked(cred, store)).revoked, true);

  const r = await verify(cred, { store, holderKey: holder });
  assert.equal(r.status, NO_MATCH);
  assert.match(r.reason, /revoked/);

  // Anyone with the store can see it without the issuer's cooperation.
  assert.equal((await isRevoked(cred, store)).nullifierId, out.nullifierId);
});

// ---------------------------------------------------------------- 4. no store
test('4. no store -> UNKNOWN; never a fake VALID', async () => {
  const holder = alice();
  const cred = ticket(holder);

  const r = await verify(cred, { holderKey: holder }); // store omitted
  assert.equal(r.status, UNKNOWN);
  assert.match(r.reason, /no nullifier store/);
  assert.equal(r.checks.signature, true); // the other checks passed
  assert.equal(r.checks.revocation, 'unknown');

  // A noneStore behaves the same as no store.
  const r2 = await verify(cred, { store: noneStore(), holderKey: holder });
  assert.equal(r2.status, UNKNOWN);

  assert.equal((await isRevoked(cred, null)).revoked, 'UNKNOWN');
  assert.equal((await isRevoked(cred, noneStore())).revoked, 'UNKNOWN');
});

// ---------------------------------------------------------------- 5. recovery
test('5. 2-of-3 recovery reconstructs -> VALID; 1 share does not', async () => {
  // A recoverable identity: its signing seed is split into shares; no one party holds it.
  const rec = makeRecoverableKey('ed25519', 2, 3);
  // (The test reconstructs once to model the same holder verifying afterwards.)
  const pem = reconstruct(rec.shares.slice(0, 2)).toString('utf8');
  const holder = {
    ...makeHolder('ed25519', pem),
    recovery: { type: 'shares', m: 2, n: 3 },
  };
  const shares = rec.shares;
  const cred = ticket(holder);
  const store = memoryStore();
  assert.equal((await verify(cred, { store, holderKey: holder })).status, VALID);

  // 1 share is not enough.
  assert.throws(() => recover(cred, { shares: [shares[0]] }), /needs 2 distinct shares/);

  // 2 of 3 reconstruct the same key from the seed.
  const { holderKey: rotated, event } = recover(cred, { shares: [shares[0], shares[2]] });
  assert.equal(event.type, 'Recovered');
  assert.ok(event.signature);
  assert.equal(rotated.publicKeyPem, holder.publicKeyPem);

  const r = await verify(cred, { store, holderKey: rotated });
  assert.equal(r.status, VALID, r.reason);
});

test('5b. guardian 2-of-3 rotates to a new key; 1 guardian refused', async () => {
  // Guardians co-sign a brand-new holder key (rotation, not reconstruction).
  const issuerHolder = alice();
  const newHolder = alice();

  const guardians = [alice(), alice(), alice()];
  const recovery = {
    type: 'guardians',
    m: 2,
    guardians: guardians.map((g, i) => ({ id: `g${i + 1}`, publicKeyPem: g.publicKeyPem })),
  };
  const cred = ticket({ ...issuerHolder, recovery });
  const store = memoryStore();
  assert.equal((await verify(cred, { store, holderKey: issuerHolder })).status, VALID);

  const challenge = makeChallenge();
  const newKeyPem = newHolder.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const sig = (g) => ({
    id: `g${guardians.indexOf(g) + 1}`,
    sig: guardianSign(g, canonicalize({ vp: 'credenzza-recovery/1', nullifierId: cred.nullifier.id, challenge, domain: null })),
  });

  // only one guardian -> refused
  assert.throws(() => recover(cred, { challenge, signatures: [sig(guardians[0])], newKeyPem }), /needs 2 guardian/);

  const { holderKey: rotated } = recover(cred, { challenge, signatures: [sig(guardians[0]), sig(guardians[2])], newKeyPem });
  assert.equal(rotated.publicKeyPem, newHolder.publicKeyPem);

  // The credential is signed by the ISSUER (here == issuerHolder) and still verifies.
  assert.equal((await verify(cred, { store, holderKey: issuerHolder })).status, VALID);
  // The rotated holder key is now the credential's holder, so verifying with it is VALID.
  assert.equal((await verify(cred, { store, holderKey: rotated })).status, VALID);

  // The rotated key presents; the verifier binds the presentation to its challenge.
  const req = { challenge: makeChallenge(), disclose: ['seat'] };
  const vp = present(cred, req, rotated);
  const vres = await verifyPresentation(vp, req, { store, holderKey: rotated });
  assert.equal(vres.status, VALID, vres.reason);

  // A forgotten old key can no longer present to this verifier.
  const staleVp = present(cred, req, issuerHolder);
  const stale = await verifyPresentation(staleVp, req, { store, holderKey: rotated });
  assert.equal(stale.status, NO_MATCH);
});

// ---------------------------------------------------------------- 6. unknown alg
test('6. unknown alg -> NO MATCH "unknown algorithm", never a silent pass', async () => {
  const holder = alice();
  const cred = ticket(holder);
  const store = memoryStore();
  const mangled = structuredClone(cred);
  mangled.alg = 'ml-dsa-65'; // named from outside, but not registered here
  const r = await verify(mangled, { store, holderKey: holder });
  assert.equal(r.status, NO_MATCH);
  assert.match(r.reason, /unknown algorithm: ml-dsa-65/);

  // Issuing with an unknown alg is refused outright.
  assert.throws(() => ticket({ ...holder, alg: 'quantum-magic' }), /unknown algorithm/);
});

test('6b. alg is named from outside: a registered alg migrates the credential', async () => {
  // A pluggable algorithm proves the alg field is the migration seam.
  registerAlg('ml-dsa-test', {
    generate: () => crypto.generateKeyPairSync('ed25519'),
    exportPublic: (p) => p.export({ type: 'spki', format: 'pem' }).toString(),
    importPublic: (pem) => crypto.createPublicKey(pem),
    sign: (d, k) => crypto.sign(null, Buffer.from(d), k).toString('base64url'),
    verify: (d, s, p) => crypto.verify(null, Buffer.from(d), p, Buffer.from(s, 'base64url')),
  });
  assert.ok(listAlgs().includes('ml-dsa-test'));
  const holder = { ...generateKey('ml-dsa-test'), subjectId: HOLDER_ID, issuer: 'did:credenzza:issuer' };
  const cred = ticket(holder);
  const r = await verify(cred, { store: memoryStore(), holderKey: holder });
  assert.equal(r.status, VALID, r.reason);
});

// ---------------------------------------------------------------- 7. use before revoke
test('7. a use before revoke remains provable (revocation is not retroactive)', async () => {
  const holder = alice();
  const store = memoryStore();
  const cred = ticket(holder);

  // Entry is used: holder presents to a challenge, the verifier records it.
  const entryReq = { challenge: makeChallenge(), domain: 'gate-4' };
  const vp = present(cred, entryReq, holder);
  const entry = await verifyPresentation(vp, entryReq, { store, holderKey: holder });
  assert.equal(entry.status, VALID, entry.reason);
  const admission = { at: new Date().toISOString(), result: entry.status, vp };

  // Later, the ticket is revoked. The credential's signature never changed.
  await revoke(cred, store);

  const now = await verifyPresentation(vp, entryReq, { store, holderKey: holder });
  assert.equal(now.status, NO_MATCH); // as of now: revoked
  assert.match(now.reason, /revoked/);

  // The admission record stands: it captured VALID before the revoke; revocation did
  // not rewrite history. Re-checking the historical proof without a store is UNKNOWN,
  // which is honest: the record is the proof, the store is the live status.
  assert.equal(admission.result, VALID);
  const historical = await verifyPresentation(admission.vp, entryReq, { holderKey: holder });
  assert.equal(historical.status, UNKNOWN);
  assert.match(historical.reason, /no nullifier store/);
  // Re-checking that historical proof against the store as it was then (a snapshot) still verifies.
  const snapshot = memoryStore({
    [cred.nullifier.id]: null,
  });
  const snapshotStore = { async get() { return null; }, async put() {} };
  assert.equal((await verifyPresentation(admission.vp, entryReq, { store: snapshotStore, holderKey: holder })).status, VALID);
});

// ---------------------------------------------------------------- stores & primitives
test('file store persists revocations across instances', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'credenzza-'));
  const file = path.join(dir, 'nullifiers.json');

  const holder = alice();
  const cred = ticket(holder);
  const s1 = fileStore(file);
  await revoke(cred, s1);

  const s2 = fileStore(file); // fresh instance, same file
  assert.equal((await isRevoked(cred, s2)).revoked, true);
  assert.equal((await verify(cred, { store: s2, holderKey: holder })).status, NO_MATCH);
});

test('sha256 matches Node crypto', () => {
  for (const s of ['', 'abc', 'credenzza', 'x'.repeat(1000)]) {
    const expected = crypto.createHash('sha256').update(s).digest('hex');
    assert.equal(sha256Hex(s), expected, s.slice(0, 8));
  }
});

test('canonicalize is order-independent (JCS)', () => {
  assert.equal(canonicalize({ b: 1, a: 2 }), '{"a":2,"b":1}');
  assert.equal(canonicalize({ a: [{ y: 1, x: 2 }] }), '{"a":[{"x":2,"y":1}]}');
});

test('shamir split/reconstruct round-trips and needs m shares', () => {
  const secret = crypto.randomBytes(32);
  const shares = split(secret, 3, 5);
  assert.deepEqual(reconstruct(shares.slice(0, 3)), secret);
  assert.deepEqual(reconstruct([shares[0], shares[2], shares[4]]), secret);
  assert.notDeepEqual(reconstruct(shares.slice(0, 2)), secret);
});

test('presentation binds to the challenge (replay fails)', async () => {
  const holder = alice();
  const store = memoryStore();
  const cred = ticket(holder);
  const req = { challenge: makeChallenge() };
  const vp = present(cred, req, holder);
  assert.equal((await verifyPresentation(vp, req, { store, holderKey: holder })).status, VALID);
  const other = { challenge: makeChallenge() };
  assert.equal((await verifyPresentation(vp, other, { store, holderKey: holder })).status, NO_MATCH);
});

test('secp256k1 algorithm issues and verifies', async () => {
  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const holder = makeHolder('secp256k1', privateKey.export({ type: 'pkcs8', format: 'pem' }).toString());
  const cred = ticket(holder);
  assert.equal(cred.proof.cryptosuite, 'secp256k1');
  const r = await verify(cred, { store: memoryStore(), holderKey: holder });
  assert.equal(r.status, VALID, r.reason);
});
