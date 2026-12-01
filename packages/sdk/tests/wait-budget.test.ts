import { generateKeyPairSync } from 'node:crypto';
import { bundleSigningContent, signEd25519 } from '@aithorized/core';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Aithorized, AithorizedExpiredError, AithorizedWaitTooLongError, type AithorizedTransport } from '../src/index.js';

/**
 * docs/05 T-33: a hook whose host kills it at a timeout lets the call run, so the SDK must decide before that limit
 * (`maxWaitMs`): refuse a policy wait longer than it, and never wait past it, even when the event stream stalls.
 */
const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const x = (publicKey.export({ format: 'jwk' }) as { x: string }).x;
const PINNED = { keyId: 'policy-v1', publicKeyJwk: { kty: 'OKP' as const, crv: 'Ed25519' as const, x } };

function signedBundle(ttlSeconds: number): Record<string, unknown> {
  const content = {
    version: 1,
    keyId: PINNED.keyId,
    defaults: { unmatched: 'ALLOW', ttlSeconds: 300 },
    rules: [{ id: 'refund', match: { tool: 'stripe.refund' }, effect: 'REQUIRE_APPROVAL', riskLevel: 'HIGH', ttlSeconds }],
    autoRules: []
  };
  return { ...content, signature: signEd25519(privateKey, bundleSigningContent(content)) };
}

/** A server that accepts the request (expiring in an hour) and a phone that never answers: the stream stalls. */
function silentPhone(ttlSeconds: number) {
  const calls: string[] = [];
  const transport = {
    policyBundle: async () => signedBundle(ttlSeconds),
    createRequest: async () => {
      calls.push('createRequest');
      return { id: 'req_1', status: 'PENDING', expiresAt: new Date(Date.now() + 3_600_000).toISOString() };
    },
    // eslint-disable-next-line require-yield -- a stream that stalls: connected, never yields, never ends
    async *events() {
      calls.push('events');
      await new Promise(() => {}); // connected, no data, never closes
    },
    decisionBundle: async () => {
      throw new Error('unused');
    },
    reportExecution: async () => {},
    observations: async () => {}
  } as unknown as AithorizedTransport;
  return { transport, calls };
}

const az = (transport: AithorizedTransport, maxWaitMs?: number) =>
  new Aithorized({ agentKey: 'ak_test', agentId: 'agt_T', tenantId: 'ten_T', pinnedPolicyKey: PINNED, clockSkewAllowanceMs: 1000, transport, ...(maxWaitMs ? { maxWaitMs } : {}) });

describe('maxWaitMs (docs/05 T-33)', () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('refuses a policy wait longer than the integration can wait, before creating any request', async () => {
    const { transport, calls } = silentPhone(300);
    let ran = false;
    const op = az(transport, 60_000).withApproval({ action: 'stripe.refund' }, async () => {
      ran = true;
    });
    const err = await op({}).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AithorizedWaitTooLongError);
    expect((err as Error).message).toMatch(/waits up to 300 s.*can wait \(60 s\)/);
    expect(calls).not.toContain('createRequest');
    expect(ran).toBe(false);
  });

  it('a phone that never answers over a stalled stream: expired at maxWaitMs, the call never runs', async () => {
    const { transport, calls } = silentPhone(30);
    let ran = false;
    const op = az(transport, 40_000).withApproval({ action: 'stripe.refund' }, async () => {
      ran = true;
    });
    let settled: unknown = 'pending';
    const done = op({}).then(
      () => (settled = 'ran'),
      (e: unknown) => (settled = e)
    );

    await vi.advanceTimersByTimeAsync(38_000);
    expect(settled).toBe('pending');
    expect(calls).toEqual(['createRequest', 'events']);

    await vi.advanceTimersByTimeAsync(3_000);
    await done;
    expect(settled).toBeInstanceOf(AithorizedExpiredError);
    expect(ran).toBe(false);
  });

  it('without maxWaitMs the wait follows the server (no early expiry)', async () => {
    const { transport } = silentPhone(30);
    let settled: unknown = 'pending';
    void az(transport).guard('stripe.refund', {}).then(
      () => (settled = 'ran'),
      (e: unknown) => (settled = e)
    );
    await vi.advanceTimersByTimeAsync(60_000);
    expect(settled).toBe('pending');
  });
});
