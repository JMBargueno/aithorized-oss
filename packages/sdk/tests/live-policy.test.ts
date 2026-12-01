import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  jcs,
  keyObjectToJwk,
  signEd25519,
  type PolicyBundle,
  type PolicyRule
} from '@aithorized/core';
import {
  Aithorized,
  AithorizedDeniedError,
  AithorizedHttpError,
  HttpTransport,
  PolicySource,
  type AgentEvent,
  type AithorizedTransport
} from '../src/index.js';

const NOW = 1_795_773_600_000;

function makeSignedBundle(
  version: number,
  rules: PolicyRule[],
  keyPair = generateKeyPairSync('ed25519')
) {
  const pub = keyObjectToJwk(keyPair.publicKey, false) as { kty: 'OKP'; crv: 'Ed25519'; x: string };
  const keyId = 'policy-key-1';
  const unsigned: Omit<PolicyBundle, 'signature'> = {
    version,
    keyId,
    defaults: { unmatched: 'ALLOW', ttlSeconds: 300 },
    rules,
    autoRules: []
  };
  const signature = signEd25519(keyPair.privateKey, jcs(unsigned));
  const bundle: PolicyBundle = { ...unsigned, signature };
  const pinnedKey = { keyId, publicKeyJwk: pub };
  return { bundle, pinnedKey, keyPair };
}

function makeStubTransport(overrides: Partial<AithorizedTransport>): AithorizedTransport {
  return {
    createRequest: async () => { throw new Error('unused'); },
    events: async function* () {},
    decisionBundle: async () => { throw new Error('unused'); },
    reportExecution: async () => {},
    policyBundle: async () => null,
    observations: async () => {},
    ...overrides
  };
}

describe('live policy updates & anti-downgrade', () => {
  it('PolicySource rejects a replayed lower-version bundle (anti-downgrade)', async () => {
    const kp = generateKeyPairSync('ed25519');
    const v2 = makeSignedBundle(2, [{ id: 'deny-prod', match: { tool: 'prod.drop' }, effect: 'DENY' }], kp);
    const v1 = makeSignedBundle(1, [{ id: 'allow-prod', match: { tool: 'prod.drop' }, effect: 'ALLOW' }], kp);

    let current: PolicyBundle = v2.bundle;
    const source = new PolicySource(
      makeStubTransport({ policyBundle: async () => current }),
      v2.pinnedKey,
      null,
      () => NOW
    );

    const first = await source.getEffective();
    expect(first.degraded).not.toBe(true);
    expect(first.version).toBe(2);

    // Simulate replay of older signed bundle v1 on forced refresh
    current = v1.bundle;
    const downgraded = await source.getEffective(true);
    expect(downgraded.degraded).toBe(true);
  });

  it('Aithorized with livePolicyUpdates refreshes immediately on policy.updated SSE event', async () => {
    const kp = generateKeyPairSync('ed25519');
    const v1 = makeSignedBundle(1, [{ id: 'r1', match: { tool: 'db.write' }, effect: 'ALLOW' }], kp);
    const v2 = makeSignedBundle(2, [{ id: 'r1', match: { tool: 'db.write' }, effect: 'DENY' }], kp);

    let currentBundle = v1.bundle;
    let pushEvent: ((ev: AgentEvent) => void) | undefined;
    let aborted = false;

    const transport = makeStubTransport({
      policyBundle: async () => currentBundle,
      policyEvents: async function* (signal?: AbortSignal) {
        signal?.addEventListener('abort', () => { aborted = true; }, { once: true });
        while (!signal?.aborted) {
          const ev = await new Promise<AgentEvent | null>((resolve) => {
            pushEvent = resolve;
            signal?.addEventListener('abort', () => resolve(null), { once: true });
          });
          if (!ev) return;
          yield ev;
        }
      }
    });

    const az = new Aithorized({
      agentKey: 'ak_test_live',
      agentId: 'agt_1',
      tenantId: 'ten_1',
      pinnedPolicyKey: v1.pinnedKey,
      transport,
      now: () => NOW,
      livePolicyUpdates: true
    });

    try {
      // Initial call caches v1 (ALLOW) for 60s
      const first = await az.guard('db.write', {});
      expect(first.decision).toBe('ALLOW');

      // Server updates policy to v2 (DENY) and pushes SSE invalidation (clock has NOT advanced!)
      currentBundle = v2.bundle;
      pushEvent?.({ event: 'policy.updated', data: { version: 2 } });

      // Give microtask queue a tick for the background pre-fetch
      await new Promise((r) => setTimeout(r, 20));

      // Next call must immediately enforce v2 (DENY)
      await expect(az.guard('db.write', {})).rejects.toBeInstanceOf(AithorizedDeniedError);
    } finally {
      az.close();
      expect(aborted).toBe(true);
    }
  });

  it('stops reconnecting policyEvents on 401/403 and fails closed', async () => {
    const kp = generateKeyPairSync('ed25519');
    const v1 = makeSignedBundle(1, [{ id: 'r1', match: { tool: 'db.write' }, effect: 'ALLOW' }], kp);
    let attempts = 0;

    const transport = makeStubTransport({
      policyBundle: async () => v1.bundle,
      policyEvents: () => ({
        async next() {
          attempts++;
          throw new AithorizedHttpError(401, 'API_KEY_REVOKED', 'revoked');
        },
        async return() {
          return { done: true as const, value: undefined };
        },
        async throw(err: unknown) {
          throw err;
        },
        [Symbol.asyncIterator]() {
          return this;
        }
      })
    });

    const az = new Aithorized({
      agentKey: 'ak_test_revoked',
      agentId: 'agt_1',
      tenantId: 'ten_1',
      pinnedPolicyKey: v1.pinnedKey,
      transport,
      now: () => NOW,
      livePolicyUpdates: true
    });

    await new Promise((r) => setTimeout(r, 30));
    az.close();
    expect(attempts).toBe(1);
  });

  it('HttpTransport invokes onPolicyVersion when X-Aithorized-Policy-Version header is present', async () => {
    const seen: number[] = [];
    const transport = new HttpTransport({
      baseUrl: 'http://localhost:9999/v1',
      agentKey: 'ak_test',
      sdkVersion: '0.0.0',
      onPolicyVersion: (v) => seen.push(v),
      fetchImpl: async () =>
        new Response(JSON.stringify({ accepted: 1 }), {
          status: 202,
          headers: { 'Content-Type': 'application/json', 'X-Aithorized-Policy-Version': '9' }
        })
    });

    await transport.observations({ agentId: 'agt_1', observations: [] });
    expect(seen).toEqual([9]);
  });
});
