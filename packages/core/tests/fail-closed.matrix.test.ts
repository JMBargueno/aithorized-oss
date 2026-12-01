import { describe, expect, it } from 'vitest';
import {
  mergePolicies,
  evaluatePolicy,
  createLocalDeadline,
  awaitResolutionBeforeDeadline,
  verifyDecisionBundle,
  signEcdsaP256,
  decisionSigningInput,
  payloadHash,
  jcs,
  JcsError,
  MIN_TTL_SECONDS,
  MAX_TTL_SECONDS,
  type DecisionBundle,
  type DecisionObject,
  type PolicyBundle,
  type VerifyDecisionOptions
} from '../src/index.js';
import { loadVector } from '../src/vectors.js';

/**
 * Fail-closed matrix (docs/05-threat-model.md section 5).
 * Each row that applies to the core is exercised here.
 */

const NOW = Date.parse('2026-11-27T10:00:00.000Z');

const lenientBundle: PolicyBundle = {
  version: 1,
  defaults: { unmatched: 'ALLOW', ttlSeconds: 300 },
  rules: [{ id: 'safe', match: { tool: 'safe.op' }, effect: 'ALLOW' }],
  autoRules: [],
  signature: 'sig',
  keyId: 'k'
};

describe('fail-closed matrix (docs/05 section 5)', () => {
  it('backend unreachable on create -> the SDK must reject (deadline + retry caps)', async () => {
    // A rejected resolution is a fail-closed signal: the helper returns
    // the expired marker and never executes anything.
    const deadline = createLocalDeadline(new Date(Date.now() + 50).toISOString(), { clockSkewAllowanceMs: 0 });
    const unreachable = new Promise<never>((_resolve, reject) =>
      setTimeout(() => reject(new Error('ENETUNREACH')), 10)
    );
    const result = await awaitResolutionBeforeDeadline(unreachable, deadline);
    expect(result).toEqual({ resolved: false, expired: true });
  });

  it('TTL reached / SSE drops with no resolution -> EXPIRED, nothing executed', async () => {
    const deadline = createLocalDeadline(new Date(Date.now() + 40).toISOString(), { clockSkewAllowanceMs: 0 });
    const sse = new Promise<never>(() => {}); // connection silently dropped
    const result = await awaitResolutionBeforeDeadline(sse, deadline);
    expect(result).toEqual({ resolved: false, expired: true });
  });

  it('bundle invalid -> strictest local policy (no silent approval)', () => {
    const effective = mergePolicies(null, null, { bundleState: 'invalid' });
    const result = evaluatePolicy(effective, { tool: 'safe.op', nowMs: NOW });
    expect(result.effect).toBe('REQUIRE_APPROVAL');
    expect(result.riskLevel).toBe('HIGH');
    expect(result.degraded).toBe(true);
  });

  it('bundle stale (> 24 h) -> matched rules become REQUIRE_APPROVAL CRITICAL', () => {
    const effective = mergePolicies(null, lenientBundle, { bundleState: 'stale' });
    const result = evaluatePolicy(effective, { tool: 'safe.op', nowMs: NOW });
    expect(result.effect).toBe('REQUIRE_APPROVAL');
    expect(result.riskLevel).toBe('CRITICAL');
    expect(result.degraded).toBe(true);
  });

  it('bundle missing with no local policy -> REQUIRE_APPROVAL, never ALLOW', () => {
    const effective = mergePolicies(null, null, { bundleState: 'missing' });
    const result = evaluatePolicy(effective, { tool: 'whatever.op', nowMs: NOW });
    expect(result.effect).toBe('REQUIRE_APPROVAL');
  });

  it('signature or hash verification failure in SDK -> do not execute', () => {
    const { testKey } = loadVector<{
      testKey: { privateJwk: { kty: 'EC'; crv: 'P-256'; x: string; y: string; d: string } };
    }>('signing');
    const publicJwk = { kty: 'EC' as const, crv: 'P-256' as const, x: testKey.privateJwk.x, y: testKey.privateJwk.y };
    const payload = { amount: 1 };
    const decisionObject: DecisionObject = {
      v: 1,
      tenantId: 'ten_T',
      requestId: 'req_T',
      decision: 'APPROVE',
      payloadHash: payloadHash(payload),
      finalPayloadHash: payloadHash(payload),
      feedbackHash: null,
      policyVersion: 1,
      signedAt: '2026-11-27T10:00:00.000Z',
      nonce: 'n'
    };
    const signature = signEcdsaP256(testKey.privateJwk, decisionSigningInput(decisionObject));
    const bundle: DecisionBundle = {
      requestId: 'req_T',
      tenantId: 'ten_T',
      status: 'APPROVED',
      payloadHash: payloadHash(payload),
      finalPayload: { amount: 2 }, // does not hash to finalPayloadHash
      finalPayloadHash: payloadHash(payload),
      rejectionFeedback: null,
      policyVersion: 1,
      signatures: [
        {
          userId: 'usr_A',
          deviceId: 'dev_A',
          keyId: 'dev_A:STRONG',
          publicJwk,
          decisionObject,
          signature,
          timestamp: decisionObject.signedAt
        }
      ],
      deviceKeyDirectory: { version: 1, keys: [{ keyId: 'dev_A:STRONG', userId: 'usr_A', class: 'STRONG', publicJwk, revoked: false }] }
    };
    const options: VerifyDecisionOptions = {
      originalPayload: payload,
      editableFields: [],
      approversRequired: 1,
      riskLevel: 'LOW',
      tenantId: 'ten_T',
      requestId: 'req_T'
    };
    const result = verifyDecisionBundle(bundle, options);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.code).toBe('FINAL_PAYLOAD_HASH_MISMATCH');
  });

  it('un-canonicalizable payload (lone surrogate) -> JcsError, cannot hash, cannot proceed', () => {
    expect(() => jcs({ s: 'bad\ud800' })).toThrowError(JcsError);
  });

  it('TTL clamping contract pinned for the backend slice (docs/03 section 2.1)', () => {
    expect(MIN_TTL_SECONDS).toBe(30);
    expect(MAX_TTL_SECONDS).toBe(3600);
  });
});
