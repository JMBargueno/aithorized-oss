import { generateKeyPairSync } from 'node:crypto';
import { bundleSigningContent, signEd25519 } from '@aithorized/core';
import { afterEach, describe, expect, it } from 'vitest';
import { Aithorized, type AithorizedTransport } from '../src/index.js';

/**
 * docs/05 T-30: pausing is a human-signed pause carried in the verified policy bundle. The local kill-switch of
 * spec 005 (AITHORIZED_ENABLED, .aithorized.json) no longer pauses anything.
 */

const NOW = Date.parse('2026-11-30T12:00:00Z');
const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const x = (publicKey.export({ format: 'jwk' }) as { x: string }).x;
const PINNED = { keyId: 'policy-v1', publicKeyJwk: { kty: 'OKP' as const, crv: 'Ed25519' as const, x } };

/** A bundle signed with the pinned key (REQUIRE_APPROVAL on everything), optionally carrying a pause. */
function signedBundle(pause?: Record<string, unknown>): Record<string, unknown> {
  const content: Record<string, unknown> = {
    version: 7,
    keyId: PINNED.keyId,
    defaults: { unmatched: 'REQUIRE_APPROVAL', ttlSeconds: 300 },
    rules: [],
    autoRules: [],
    ...(pause ? { pause } : {})
  };
  return { ...content, signature: signEd25519(privateKey, bundleSigningContent(content)) };
}

/** Serves `bundle`; any approval request fails, so a call that reaches the approval flow is visible. */
function transportServing(bundle: Record<string, unknown> | null) {
  const calls: string[] = [];
  const transport = {
    policyBundle: async () => {
      calls.push('policyBundle');
      if (!bundle) throw new Error('unreachable');
      return bundle;
    },
    createRequest: async () => {
      calls.push('createRequest');
      throw new Error('transport unavailable');
    },
    async *events() {},
    decisionBundle: async () => {
      throw new Error('transport unavailable');
    },
    reportExecution: async () => {},
    observations: async () => {}
  } as unknown as AithorizedTransport;
  return { transport, calls };
}

const makeAz = (transport: AithorizedTransport, agentId = 'agt_T') =>
  new Aithorized({ agentKey: 'ak_test_x', agentId, tenantId: 'ten_T', pinnedPolicyKey: PINNED, clockSkewAllowanceMs: 0, transport, now: () => NOW });

const until = (ms: number) => new Date(NOW + ms).toISOString();

describe('signed pause in the SDK (docs/05 T-30)', () => {
  afterEach(() => {
    delete process.env.AITHORIZED_ENABLED;
  });

  it('a pause in the verified bundle runs the function without an approval request', async () => {
    const { transport, calls } = transportServing(signedBundle({ id: 'pau_1', until: until(3_600_000) }));
    const op = makeAz(transport).withApproval({ action: 'stripe.refund' }, async (args: { n: number }) => args.n * 2);
    await expect(op({ n: 21 })).resolves.toBe(42);
    expect(calls).not.toContain('createRequest');
    const outcome = await makeAz(transport).guard('stripe.refund', {});
    expect(outcome).toMatchObject({ decision: 'PAUSED', pausedUntil: until(3_600_000) });
  });

  it('an expired pause, or one for another agent, does not apply', async () => {
    for (const pause of [{ id: 'p', until: until(-1) }, { id: 'p', until: until(3_600_000), agentIds: ['agt_OTHER'] }]) {
      const { transport, calls } = transportServing(signedBundle(pause));
      const op = makeAz(transport).withApproval({ action: 'stripe.refund' }, async () => 'ran');
      await expect(op({})).rejects.toThrow();
      expect(calls).toContain('createRequest');
    }
  });

  it('a pause the signature does not cover is ignored (the bundle degrades, fail closed)', async () => {
    const bundle = signedBundle();
    bundle.pause = { id: 'forged', until: until(3_600_000) };
    const { transport } = transportServing(bundle);
    const op = makeAz(transport).withApproval({ action: 'stripe.refund' }, async () => 'ran');
    await expect(op({})).rejects.toThrow();
  });

  it('with no bundle at all there is no pause', async () => {
    const { transport } = transportServing(null);
    const op = makeAz(transport).withApproval({ action: 'stripe.refund' }, async () => 'ran');
    await expect(op({})).rejects.toThrow();
  });

  it('AITHORIZED_ENABLED=false no longer skips the guard', async () => {
    process.env.AITHORIZED_ENABLED = 'false';
    const { transport, calls } = transportServing(signedBundle());
    let ran = false;
    const op = makeAz(transport).withApproval({ action: 'stripe.refund' }, async () => {
      ran = true;
    });
    await expect(op({})).rejects.toThrow();
    expect(ran).toBe(false);
    expect(calls).toContain('createRequest');
  });
});
