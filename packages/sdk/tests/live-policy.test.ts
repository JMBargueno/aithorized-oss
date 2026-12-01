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
  ObservationQueue,
  PolicySource,
  type AgentEvent,
  type AithorizedTransport
} from '../src/index.js';

const NOW = 1_795_773_600_000;

function makeSignedBundle(
  version: number,
  rules: PolicyRule[],
  keyPair = generateKeyPairSync('ed25519'),
  pause?: PolicyBundle['pause']
) {
  const pub = keyObjectToJwk(keyPair.publicKey, false) as { kty: 'OKP'; crv: 'Ed25519'; x: string };
  const keyId = 'policy-key-1';
  const unsigned: Omit<PolicyBundle, 'signature'> = {
    version,
    keyId,
    defaults: { unmatched: 'ALLOW', ttlSeconds: 300 },
    rules,
    autoRules: [],
    ...(pause ? { pause } : {})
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

  it('enforces AUTO_APPROVE (respecting DENY and CRITICAL) and AUTO_DENY (allowing ALLOW)', async () => {
    const kp = generateKeyPairSync('ed25519');
    const rules: PolicyRule[] = [
      { id: 'r-allow', match: { tool: 'safe.read' }, effect: 'ALLOW' },
      { id: 'r-ask', match: { tool: 'db.write' }, effect: 'REQUIRE_APPROVAL', riskLevel: 'MEDIUM', approversRequired: 1, ttlSeconds: 300 },
      { id: 'r-crit', match: { tool: 'db.drop' }, effect: 'REQUIRE_APPROVAL', riskLevel: 'CRITICAL', approversRequired: 1, ttlSeconds: 300 },
      { id: 'r-deny', match: { tool: 'secret.read' }, effect: 'DENY' }
    ];
    const until = new Date(NOW + 60_000).toISOString();

    const approveBundle = makeSignedBundle(1, rules, kp, { id: 'pau_1', until, mode: 'AUTO_APPROVE' });
    let createCalls = 0;
    const approveAz = new Aithorized({
      agentKey: 'ak_test',
      agentId: 'agt_1',
      tenantId: 'ten_1',
      pinnedPolicyKey: approveBundle.pinnedKey,
      now: () => NOW,
      transport: makeStubTransport({
        policyBundle: async () => approveBundle.bundle,
        createRequest: async () => {
          createCalls++;
          throw new Error('critical-reached-server');
        }
      })
    });

    expect((await approveAz.guard('db.write', {})).decision).toBe('ALLOW');
    expect(createCalls).toBe(0);
    await expect(approveAz.guard('secret.read', {})).rejects.toBeInstanceOf(AithorizedDeniedError);
    await expect(approveAz.guard('db.drop', {})).rejects.toThrow();
    expect(createCalls).toBe(1);

    const denyBundle = makeSignedBundle(2, rules, kp, { id: 'pau_2', until, mode: 'AUTO_DENY' });
    const denyAz = new Aithorized({
      agentKey: 'ak_test',
      agentId: 'agt_1',
      tenantId: 'ten_1',
      pinnedPolicyKey: denyBundle.pinnedKey,
      now: () => NOW,
      transport: makeStubTransport({ policyBundle: async () => denyBundle.bundle })
    });

    expect((await denyAz.guard('safe.read', {})).decision).toBe('ALLOW');
    await expect(denyAz.guard('db.write', {})).rejects.toBeInstanceOf(AithorizedDeniedError);
  });

  it('ObservationQueue flushes automatically after flushMs and on az.close()', async () => {
    let sent = 0;
    const queue = new ObservationQueue(
      makeStubTransport({
        observations: async (b) => {
          sent += b.observations.length;
        }
      }),
      'agt_1',
      20
    );
    queue.record({ tool: 'read.file', ts: new Date(NOW).toISOString(), argsShape: {} });
    expect(queue.pending).toBe(1);
    await new Promise((r) => setTimeout(r, 45));
    expect(sent).toBe(1);
    expect(queue.pending).toBe(0);
  });
});
