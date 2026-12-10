// Credenzza end-to-end demo: issue -> verify -> revoke -> verify (NO MATCH) ->
// recover -> verify (VALID). Local only, no network, no chain.
//
// Two credentials are used because revocation is permanent for a nullifier, while
// recovery is about a lost key. Recovering a *revoked* credential is meaningless
// (its nullifier stays revoked); so we demo revocation on one, recovery on a fresh one.
//
// Run: npm run demo

import {
  issue, verify, present, verifyPresentation, makeChallenge,
  revoke, isRevoked, recover, makeRecoverableKey, reconstruct,
  memoryStore, importPrivateKeyPem,
} from '../src/index.js';
import crypto from 'node:crypto';

const line = (s) => console.log(`\n=== ${s} ===`);

function makeHolder(recovery) {
  const rec = makeRecoverableKey('ed25519', 2, 3);
  const pem = reconstruct(rec.shares.slice(0, 2)).toString('utf8');
  const privateKey = importPrivateKeyPem(pem);
  const publicKey = crypto.createPublicKey(privateKey);
  return {
    rec,
    holder: {
      alg: 'ed25519',
      privateKey,
      publicKey,
      publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      subjectId: 'did:credenzza:alice',
      issuer: 'did:credenzza:issuer',
      recovery,
    },
  };
}

const store = memoryStore();

// ============================ A. revocation flow ============================
line('A1. issue');
const { holder: aliceA } = makeHolder({ type: 'shares', m: 2, n: 3 });
const credA = issue(
  { seat: 'B12', event: 'credenzza-summit', admission: 'general' },
  aliceA,
  { type: ['CredentialOfRight', 'EventTicket'], validUntil: '2030-01-01T00:00:00.000Z' },
);
console.log('nullifier :', credA.nullifier.id);
console.log('alg       :', credA.alg);
console.log('recovery  :', credA.recovery.type, `${credA.recovery.m}-of-${credA.recovery.n}`);
console.log('proof     :', credA.proof.cryptosuite, '·', credA.proof.proofValue.slice(0, 24) + '…');

line('A2. verify (expect VALID)');
console.log((await verify(credA, { store, holderKey: aliceA })).status);

line('A3. present at the gate, then revoke');
const req = { challenge: makeChallenge(), domain: 'gate-4' };
const vp = present(credA, req, aliceA);
const atGate = await verifyPresentation(vp, req, { store, holderKey: aliceA });
console.log('gate      :', atGate.status, '·', atGate.reason);
console.log('revoke    :', (await revoke(credA, store, { reason: 'ticket refunded' })).nullifierId.slice(0, 16) + '…');
console.log('isRevoked :', (await isRevoked(credA, store)).revoked);

line('A4. verify again (expect NO MATCH)');
const afterRevoke = await verify(credA, { store, holderKey: aliceA });
console.log(afterRevoke.status, '·', afterRevoke.reason);

line('A5. the use already made stands (revocation not retroactive)');
const snapshot = { async get() { return null; }, async put() {} }; // store as it was at admission
console.log('historical recheck:', (await verifyPresentation(vp, req, { store: snapshot, holderKey: aliceA })).status);
console.log('live recheck      :', (await verifyPresentation(vp, req, { store, holderKey: aliceA })).status);

// ============================ B. recovery flow ==============================
line('B1. issue a fresh credential');
const { rec: bobRec, holder: bob } = makeHolder({ type: 'shares', m: 2, n: 3 });
const credB = issue({ seat: 'A1', event: 'credenzza-summit' }, bob, {
  type: ['CredentialOfRight', 'EventTicket'],
  validUntil: '2030-01-01T00:00:00.000Z',
});
console.log('nullifier :', credB.nullifier.id);
console.log('verify    :', (await verify(credB, { store, holderKey: bob })).status);

line('B2. key lost — recover from 2-of-3 shares');
try {
  recover(credB, { shares: [bobRec.shares[0]] });
} catch (e) {
  console.log('1 share   : refused ->', e.message);
}
const { holderKey: recovered, event } = recover(credB, { shares: [bobRec.shares[0], bobRec.shares[2]] });
console.log('Recovered :', { type: event.type, via: event.meta.via, alg: event.alg });
console.log('same key  :', recovered.publicKeyPem === bob.publicKeyPem);

line('B3. verify with the recovered key (expect VALID)');
console.log((await verify(credB, { store, holderKey: recovered })).status);

// ============================ C. the honest states ==========================
line('C1. verifier with no nullifier store (expect UNKNOWN)');
const noStore = await verify(credB, { holderKey: recovered });
console.log(noStore.status, '·', noStore.reason);

line('C2. unknown algorithm (expect NO MATCH · unknown algorithm)');
const mangled = structuredClone(credB);
mangled.alg = 'ml-dsa-65';
const bad = await verify(mangled, { store, holderKey: recovered });
console.log(bad.status, '·', bad.reason);
