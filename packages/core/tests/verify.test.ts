import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  directorySigningInput,
  keyObjectToJwk,
  signEd25519,
  signEcdsaP256,
  decisionSigningInput,
  payloadHash,
  feedbackHash,
  verifyDecisionBundle,
  keyClassCanDecide,
  VerificationError,
  type DecisionBundle,
  type DecisionSignature,
  type DeviceKeyDirectory,
  type DecisionObject,
  type VerifyDecisionOptions
} from '../src/index.js';
import { loadVector } from '../src/vectors.js';

const { testKey } = loadVector<{
  testKey: { privateJwk: { kty: 'EC'; crv: 'P-256'; x: string; y: string; d: string } };
}>('signing');
const publicJwk = { kty: 'EC' as const, crv: 'P-256' as const, x: testKey.privateJwk.x, y: testKey.privateJwk.y };

const STRONG_KEY_ID = 'dev_01JDTESTSTRONG:STRONG';
const QUICK_KEY_ID = 'dev_01JDTESTQUICK:QUICK';
const USER_B_KEY_ID = 'dev_01JDTESTUSERB:STRONG';

const originalPayload = { chargeId: 'ch_3PqX', amount: 45000, currency: 'eur', reason: 'requested_by_customer' };

const options: VerifyDecisionOptions = {
  originalPayload,
  editableFields: [
    { path: '/amount', type: 'integer', min: 1, max: 45000, label: 'Amount (cents)' },
    { path: '/currency', type: 'enum', enum: ['eur', 'usd'], label: 'Currency' }
  ],
  approversRequired: 1,
  riskLevel: 'HIGH',
  tenantId: 'ten_01JDTESTTENANT',
  requestId: 'req_01JDF8Q4M2W0ZK7C3V9N6H5T1R'
};

function makeSignature(overrides: {
  decision: DecisionObject['decision'];
  finalPayload?: unknown;
  finalPayloadHash?: string | null;
  userId?: string;
  keyId?: string;
  classOverride?: 'QUICK' | 'STRONG';
  requestId?: string;
  nonce?: string;
}): { signature: DecisionSignature; decisionObject: DecisionObject } {
  const finalPayload = overrides.finalPayload ?? originalPayload;
  const finalPayloadHash =
    overrides.finalPayloadHash !== undefined
      ? overrides.finalPayloadHash
      : overrides.decision === 'REJECT'
        ? null
        : payloadHash(finalPayload);
  const decisionObject: DecisionObject = {
    v: 1,
    tenantId: 'ten_01JDTESTTENANT',
    requestId: overrides.requestId ?? options.requestId,
    decision: overrides.decision,
    payloadHash: payloadHash(originalPayload),
    finalPayloadHash,
    feedbackHash: overrides.decision === 'REJECT' ? feedbackHash('feedback') : null,
    policyVersion: 14,
    signedAt: '2026-11-27T10:16:41.502Z',
    nonce: overrides.nonce ?? 'nonce-1'
  };
  const signature = signEcdsaP256(testKey.privateJwk, decisionSigningInput(decisionObject));
  return {
    signature: {
      userId: overrides.userId ?? 'usr_A',
      deviceId: overrides.keyId === QUICK_KEY_ID ? 'dev_01JDTESTQUICK' : 'dev_01JDTESTSTRONG',
      keyId: overrides.keyId ?? STRONG_KEY_ID,
      publicJwk,
      decisionObject,
      signature,
      timestamp: decisionObject.signedAt
    },
    decisionObject
  };
}

function makeBundle(overrides: {
  status: DecisionBundle['status'];
  signatures: DecisionSignature[];
  finalPayload?: unknown;
  finalPayloadHash?: string | null;
  keys?: DeviceKeyDirectory['keys'];
}): DecisionBundle {
  return {
    requestId: options.requestId,
    tenantId: options.tenantId,
    status: overrides.status,
    payloadHash: payloadHash(originalPayload),
    finalPayload: overrides.finalPayload ?? originalPayload,
    finalPayloadHash: overrides.finalPayloadHash ?? payloadHash(overrides.finalPayload ?? originalPayload),
    rejectionFeedback: null,
    policyVersion: 14,
    signatures: overrides.signatures,
    deviceKeyDirectory: {
      version: 1,
      keys: overrides.keys ?? defaultKeys()
    }
  };
}

function defaultKeys(): DeviceKeyDirectory['keys'] {
  return [
    { keyId: STRONG_KEY_ID, userId: 'usr_A', class: 'STRONG', publicJwk, revoked: false },
    { keyId: QUICK_KEY_ID, userId: 'usr_A', class: 'QUICK', publicJwk, revoked: false }
  ];
}

const code = (result: ReturnType<typeof verifyDecisionBundle>): string =>
  result.ok ? 'ok' : result.error.code;

describe('decision bundle verification (docs/03 section 2.3)', () => {
  it('APPROVE with the exact payload verifies', () => {
    const { signature } = makeSignature({ decision: 'APPROVE' });
    const result = verifyDecisionBundle(makeBundle({ status: 'APPROVED', signatures: [signature] }), options);
    expect(result.ok).toBe(true);
  });

  it('MODIFIED_APPROVED within editable constraints verifies', () => {
    const modified = { ...originalPayload, amount: 20000 };
    const { signature } = makeSignature({ decision: 'APPROVE_MODIFIED', finalPayload: modified });
    const result = verifyDecisionBundle(
      makeBundle({ status: 'MODIFIED_APPROVED', signatures: [signature], finalPayload: modified }),
      options
    );
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.finalPayload).toEqual(modified);
  });

  it('rejects non-approval statuses (fail-closed)', () => {
    const { signature } = makeSignature({ decision: 'APPROVE' });
    for (const status of ['REJECTED', 'EXPIRED', 'CIRCUIT_BROKEN', 'PENDING'] as const) {
      const result = verifyDecisionBundle(makeBundle({ status, signatures: [signature] }), options);
      expect(code(result), status).toBe('BAD_STATUS');
    }
  });

  it('rejects edits outside editableFields', () => {
    const modified = { ...originalPayload, chargeId: 'ch_ATTACKER' };
    const { signature } = makeSignature({ decision: 'APPROVE_MODIFIED', finalPayload: modified });
    const result = verifyDecisionBundle(
      makeBundle({ status: 'MODIFIED_APPROVED', signatures: [signature], finalPayload: modified }),
      options
    );
    expect(code(result)).toBe('EDIT_NOT_ALLOWED');
  });

  it('rejects edits outside min/max constraints', () => {
    const modified = { ...originalPayload, amount: 50000 };
    const { signature } = makeSignature({ decision: 'APPROVE_MODIFIED', finalPayload: modified });
    const result = verifyDecisionBundle(
      makeBundle({ status: 'MODIFIED_APPROVED', signatures: [signature], finalPayload: modified }),
      options
    );
    expect(code(result)).toBe('CONSTRAINT_VIOLATED');
  });

  it('rejects edits that violate the field type', () => {
    const modified = { ...originalPayload, amount: 'forty five thousand' };
    const { signature } = makeSignature({ decision: 'APPROVE_MODIFIED', finalPayload: modified });
    const result = verifyDecisionBundle(
      makeBundle({ status: 'MODIFIED_APPROVED', signatures: [signature], finalPayload: modified }),
      options
    );
    expect(code(result)).toBe('CONSTRAINT_VIOLATED');
  });

  it('rejects enum violations', () => {
    const modified = { ...originalPayload, currency: 'btc' };
    const { signature } = makeSignature({ decision: 'APPROVE_MODIFIED', finalPayload: modified });
    const result = verifyDecisionBundle(
      makeBundle({ status: 'MODIFIED_APPROVED', signatures: [signature], finalPayload: modified }),
      options
    );
    expect(code(result)).toBe('CONSTRAINT_VIOLATED');
  });

  it('rejects QUICK key class on HIGH risk (checklist key-class enforcement)', () => {
    const { signature } = makeSignature({ decision: 'APPROVE', keyId: QUICK_KEY_ID, classOverride: 'QUICK' });
    const result = verifyDecisionBundle(makeBundle({ status: 'APPROVED', signatures: [signature] }), options);
    expect(code(result)).toBe('INSUFFICIENT_KEY_CLASS');
  });

  it('allows QUICK key class on LOW risk', () => {
    const lowOptions: VerifyDecisionOptions = { ...options, riskLevel: 'LOW' };
    const { signature } = makeSignature({ decision: 'APPROVE', keyId: QUICK_KEY_ID, classOverride: 'QUICK' });
    const result = verifyDecisionBundle(makeBundle({ status: 'APPROVED', signatures: [signature] }), lowOptions);
    expect(result.ok).toBe(true);
  });

  it('keyClassCanDecide is an allow-list: SESSION and unknown classes never decide', () => {
    for (const risk of ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const) {
      expect(keyClassCanDecide('STRONG', risk)).toBe(true);
      expect(keyClassCanDecide('SESSION', risk)).toBe(false);
      expect(keyClassCanDecide('ADMIN', risk)).toBe(false);
    }
    expect(keyClassCanDecide('QUICK', 'MEDIUM')).toBe(true);
    expect(keyClassCanDecide('QUICK', 'HIGH')).toBe(false);
  });

  it('rejects revoked keys', () => {
    const { signature } = makeSignature({ decision: 'APPROVE' });
    const result = verifyDecisionBundle(
      makeBundle({
        status: 'APPROVED',
        signatures: [signature],
        keys: [{ keyId: STRONG_KEY_ID, userId: 'usr_A', class: 'STRONG', publicJwk, revoked: true }]
      }),
      options
    );
    expect(code(result)).toBe('KEY_REVOKED');
  });

  it('rejects keys absent from the signed directory', () => {
    const { signature } = makeSignature({ decision: 'APPROVE', keyId: 'dev_UNKNOWN:STRONG' });
    const result = verifyDecisionBundle(
      makeBundle({
        status: 'APPROVED',
        signatures: [signature],
        keys: [{ keyId: STRONG_KEY_ID, userId: 'usr_A', class: 'STRONG', publicJwk, revoked: false }]
      }),
      options
    );
    expect(code(result)).toBe('KEY_NOT_IN_DIRECTORY');
  });

  it('rejects a signature over a different requestId', () => {
    // The signature is cryptographically valid for its own object, but
    // that object commits to a different request: a field mismatch.
    const { signature } = makeSignature({ decision: 'APPROVE', requestId: options.requestId + 'X' });
    const result = verifyDecisionBundle(makeBundle({ status: 'APPROVED', signatures: [signature] }), options);
    expect(code(result)).toBe('FIELD_MISMATCH');
  });

  it('normalizes high-S signatures to their low-S canonical form (C-05)', async () => {
    const { encodeEcdsaDer, parseEcdsaDer, base64urlEncode, base64urlDecode } = await import('../src/index.js');
    const { signature } = makeSignature({ decision: 'APPROVE' });
    const parsed = parseEcdsaDer(base64urlDecode(signature.signature))!;
    const N = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
    // The fixture signature is low-S; build its high-S twin (s' = N - s).
    const highS = { ...signature, signature: base64urlEncode(encodeEcdsaDer(parsed.r, N - parsed.s)) };
    const result = verifyDecisionBundle(makeBundle({ status: 'APPROVED', signatures: [highS] }), options);
    // The high-S twin is the same signature in canonical low-S form, so it verifies.
    expect(result.ok).toBe(true);
  });

  it('enforces quorum by distinct users, not signatures', () => {
    const twoUsers = {
      ...options,
      approversRequired: 2
    };
    const sigA = makeSignature({ decision: 'APPROVE', userId: 'usr_A', nonce: 'n1' });
    const sigA2 = makeSignature({ decision: 'APPROVE', userId: 'usr_A', nonce: 'n2' });
    const result = verifyDecisionBundle(
      makeBundle({ status: 'APPROVED', signatures: [sigA.signature, sigA2.signature] }),
      twoUsers
    );
    expect(code(result)).toBe('QUORUM_NOT_REACHED');

    const sigB = makeSignature({ decision: 'APPROVE', userId: 'usr_B', keyId: USER_B_KEY_ID, nonce: 'n3' });
    const withB = [...defaultKeys(), { keyId: USER_B_KEY_ID, userId: 'usr_B', class: 'STRONG' as const, publicJwk, revoked: false }];
    const ok = verifyDecisionBundle(
      makeBundle({ status: 'APPROVED', signatures: [sigA.signature, sigB.signature], keys: withB }),
      twoUsers
    );
    expect(ok.ok).toBe(true);
  });

  it('C-07: one key cannot pose as a second approver (user comes from the directory)', () => {
    const sigA = makeSignature({ decision: 'APPROVE', userId: 'usr_A', nonce: 'n1' });
    const impostor = makeSignature({ decision: 'APPROVE', userId: 'usr_B', nonce: 'n2' }); // usr_A's key, claims usr_B
    const result = verifyDecisionBundle(makeBundle({ status: 'APPROVED', signatures: [sigA.signature, impostor.signature] }), {
      ...options,
      approversRequired: 2
    });
    expect(code(result)).toBe('KEY_MISMATCH');
  });

  it('C-07: a signature made with a key that is not the directory key is rejected', () => {
    const forger = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const forgerJwk = keyObjectToJwk(forger.publicKey, false) as { x: string; y: string };
    const { signature, decisionObject } = makeSignature({ decision: 'APPROVE' });
    const forged = {
      ...signature,
      publicJwk: { kty: 'EC' as const, crv: 'P-256' as const, x: forgerJwk.x, y: forgerJwk.y },
      signature: signEcdsaP256(forger.privateKey, decisionSigningInput(decisionObject))
    };
    expect(code(verifyDecisionBundle(makeBundle({ status: 'APPROVED', signatures: [forged] }), options))).toBe('KEY_MISMATCH');
  });

  it('C-07: with a pinned key, the directory must be signed for this tenant', () => {
    const server = generateKeyPairSync('ed25519');
    const pinned = { keyId: 'policy-v1', publicKey: server.publicKey };
    const { signature } = makeSignature({ decision: 'APPROVE' });
    const unsigned = makeBundle({ status: 'APPROVED', signatures: [signature] });
    expect(code(verifyDecisionBundle(unsigned, { ...options, pinnedDirectoryKey: pinned }))).toBe('DIRECTORY_UNVERIFIED');

    const sign = (tenantId: string) => {
      const dir = { tenantId, version: 1, keys: defaultKeys() };
      return { ...dir, keyId: 'policy-v1', signature: signEd25519(server.privateKey, directorySigningInput(dir)) };
    };
    const signed = { ...unsigned, deviceKeyDirectory: sign(options.tenantId) };
    expect(verifyDecisionBundle(signed, { ...options, pinnedDirectoryKey: pinned }).ok).toBe(true);

    const otherTenant = { ...unsigned, deviceKeyDirectory: sign('ten_OTHER') };
    expect(code(verifyDecisionBundle(otherTenant, { ...options, pinnedDirectoryKey: pinned }))).toBe('DIRECTORY_UNVERIFIED');

    const tampered = { ...signed, deviceKeyDirectory: { ...signed.deviceKeyDirectory, version: 2 } };
    expect(code(verifyDecisionBundle(tampered, { ...options, pinnedDirectoryKey: pinned }))).toBe('DIRECTORY_UNVERIFIED');
  });

  it('rejects when finalPayload does not hash to finalPayloadHash', () => {
    const modified = { ...originalPayload, amount: 20000 };
    const { signature } = makeSignature({ decision: 'APPROVE_MODIFIED', finalPayload: modified });
    const result = verifyDecisionBundle(
      makeBundle({
        status: 'MODIFIED_APPROVED',
        signatures: [signature],
        finalPayload: { ...modified, amount: 1 },
        finalPayloadHash: payloadHash(modified)
      }),
      options
    );
    expect(code(result)).toBe('FINAL_PAYLOAD_HASH_MISMATCH');
  });

  it('rejects signatures that commit to a different finalPayloadHash', () => {
    const modified = { ...originalPayload, amount: 20000 };
    const { signature } = makeSignature({ decision: 'APPROVE_MODIFIED', finalPayload: modified });
    const otherHash = payloadHash({ ...modified, amount: 1 });
    const result = verifyDecisionBundle(
      makeBundle({
        status: 'MODIFIED_APPROVED',
        signatures: [signature],
        finalPayload: modified,
        finalPayloadHash: otherHash
      }),
      options
    );
    // Signature hash mismatch is caught before the final payload hash check.
    expect(code(result)).toBe('FIELD_MISMATCH');
  });

  it('APPROVED finalPayload must equal the original payload', () => {
    const sneaky = { ...originalPayload, amount: 1 };
    const { signature } = makeSignature({ decision: 'APPROVE', finalPayload: sneaky });
    const result = verifyDecisionBundle(
      makeBundle({ status: 'APPROVED', signatures: [signature], finalPayload: sneaky }),
      options
    );
    expect(code(result)).toBe('FINAL_PAYLOAD_HASH_MISMATCH');
  });

  it('VerificationError carries a stable code', () => {
    const { signature } = makeSignature({ decision: 'APPROVE', requestId: 'req_OTHER' });
    const result = verifyDecisionBundle(makeBundle({ status: 'APPROVED', signatures: [signature] }), options);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error).toBeInstanceOf(VerificationError);
      expect(result.error.code).toBe('FIELD_MISMATCH');
    }
  });
});
