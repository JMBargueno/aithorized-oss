// End-to-end smoke: payload -> payloadHash -> sign/verify AITHORIZED-DECISION-V1.
import {
  payloadHash,
  signEcdsaP256,
  verifyEcdsaP256,
  decisionSigningInput,
  jwkThumbprint
} from '../src/index.js';
import { loadVector } from '../src/vectors.js';

const { testKey, vectors } = loadVector('signing');
const publicJwk = { kty: 'EC', crv: 'P-256', x: testKey.privateJwk.x, y: testKey.privateJwk.y };

const payload = { chargeId: 'ch_3PqX', amount: 45000, currency: 'eur', reason: 'requested_by_customer' };
const hash = payloadHash(payload);
console.log('payloadHash:', hash);

const decision = {
  v: 1,
  tenantId: 'ten_T',
  requestId: 'req_T',
  decision: 'APPROVE',
  payloadHash: hash,
  finalPayloadHash: hash,
  feedbackHash: null,
  policyVersion: 1,
  signedAt: '2026-11-27T10:00:00.000Z',
  nonce: 'n1'
};
const sig = signEcdsaP256(testKey.privateJwk, decisionSigningInput(decision));
console.log('signature  :', sig.slice(0, 24) + '…');
console.log('verifies   :', verifyEcdsaP256(publicJwk, decisionSigningInput(decision), sig));
console.log('tampered   :', verifyEcdsaP256(publicJwk, decisionSigningInput({ ...decision, requestId: 'req_X' }), sig));
console.log('thumbprint :', jwkThumbprint(publicJwk));
console.log('vectors ok :', vectors.every((v) => verifyEcdsaP256(publicJwk, v.signingInput, v.signature)));
