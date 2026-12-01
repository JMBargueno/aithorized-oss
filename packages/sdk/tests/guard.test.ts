import { generateKeyPairSync } from 'node:crypto';
import { PolicySource } from '../src/policy-source.js';
import { describe, expect, it } from 'vitest';
import {
  decisionSigningInput,
  feedbackHash,
  jcs,
  keyObjectToJwk,
  payloadHash,
  signEcdsaP256,
  signEd25519,
  type DecisionBundle,
  type DecisionObject,
  type DeviceKeyDirectory,
  directorySigningInput,
  type PolicyBundle,
  type PolicyRule,
  type RequestStatus
} from '@aithorized/core';
import {
  Aithorized,
  AithorizedCircuitBrokenError,
  AithorizedDeniedError,
  AithorizedHttpError,
  AithorizedKillSwitchError,
  AithorizedSuspendedError,
  AithorizedRejectedError,
  AithorizedVerificationError,
  type AithorizedTransport
} from '../src/index.js';
import type {
  AgentEvent,
  CreateRequestBody,
  CreateResult,
  ExecutionReport,
  ObservationsBatch
} from '../src/types.js';

interface EcPair {
  publicJwk: { kty: 'EC'; crv: 'P-256'; x: string; y: string };
  privateJwk: { kty: 'EC'; crv: 'P-256'; x: string; y: string; d: string };
}

function deviceKeys(): EcPair {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const pub = keyObjectToJwk(publicKey, false) as { kty: 'EC'; crv: 'P-256'; x: string; y: string };
  const priv = keyObjectToJwk(privateKey, true) as { kty: 'EC'; crv: 'P-256'; x: string; y: string; d: string };
  return { publicJwk: pub, privateJwk: priv };
}

interface PolicyFixture {
  bundle: PolicyBundle;
  pinnedKey: { keyId: string; publicKeyJwk: { kty: 'OKP'; crv: 'Ed25519'; x: string } };
}

const RULES: PolicyRule[] = [
  { id: 'refund', match: { tool: 'stripe.refund' }, effect: 'REQUIRE_APPROVAL', riskLevel: 'HIGH', approversRequired: 1, ttlSeconds: 300 },
  { id: 'sql', match: { tool: 'sql.execute' }, effect: 'REQUIRE_APPROVAL', riskLevel: 'CRITICAL', approversRequired: 1, ttlSeconds: 300 },
  { id: 'denied', match: { tool: 'dangerous.op' }, effect: 'DENY' },
  { id: 'safe', match: { tool: 'safe.op' }, effect: 'ALLOW' },
  { id: 'shadow', match: { tool: 'shadow.op' }, effect: 'OBSERVE' }
];

/** The server Ed25519 key: signs policy bundles and, since C-07, the device key directory. */
const SERVER_KEY = generateKeyPairSync('ed25519');
const SERVER_KEY_ID = 'policy-key-1';

function makePolicyBundle(rules: PolicyRule[]): PolicyFixture {
  const { publicKey, privateKey } = SERVER_KEY;
  const pub = keyObjectToJwk(publicKey, false) as { kty: 'OKP'; crv: 'Ed25519'; x: string };
  const keyId = SERVER_KEY_ID;
  const base: Omit<PolicyBundle, 'signature'> = {
    version: 7,
    defaults: { unmatched: 'ALLOW', ttlSeconds: 300 },
    rules,
    autoRules: [],
    keyId
  };
  const signature = signEd25519(privateKey, jcs(base));
  return {
    bundle: { ...base, signature },
    pinnedKey: { keyId, publicKeyJwk: pub }
  };
}

function makeAutoPolicyFixture(): PolicyFixture {
  const { publicKey, privateKey } = SERVER_KEY;
  const pub = keyObjectToJwk(publicKey, false) as { kty: 'OKP'; crv: 'Ed25519'; x: string };
  const keyId = SERVER_KEY_ID;
  const base: Omit<PolicyBundle, 'signature'> = {
    version: 7,
    defaults: { unmatched: 'ALLOW', ttlSeconds: 300 },
    rules: [
      { id: 'auto-target', match: { tool: 'auto.tool' }, effect: 'REQUIRE_APPROVAL', riskLevel: 'MEDIUM', approversRequired: 1, ttlSeconds: 300 }
    ],
    autoRules: [
      {
        id: 'ar_auto',
        match: { tool: 'auto.tool' },
        maxRiskLevel: 'MEDIUM',
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        maxUses: 2,
        uses: 0
      }
    ],
    keyId
  };
  const signature = signEd25519(privateKey, jcs(base));
  return {
    bundle: { ...base, signature },
    pinnedKey: { keyId, publicKeyJwk: pub }
  };
}

interface BundleOpts {
  status: RequestStatus;
  payload: unknown;
  finalPayload?: unknown;
  rejectionFeedback?: string;
  userId: string;
  key: EcPair;
  tenantId: string;
  requestId: string;
  tamperFinalPayload?: unknown;
}

function makeBundle(o: BundleOpts): DecisionBundle {
  const payloadHashValue = payloadHash(o.payload);
  const finalPayload = o.finalPayload ?? o.payload;
  const finalPayloadHash = payloadHash(finalPayload);
  const decision: DecisionObject['decision'] =
    o.status === 'MODIFIED_APPROVED' ? 'APPROVE_MODIFIED' : o.status === 'APPROVED' ? 'APPROVE' : 'REJECT';
  const rejectionFeedback = o.rejectionFeedback ?? null;
  const decisionObject: DecisionObject = {
    v: 1,
    tenantId: o.tenantId,
    requestId: o.requestId,
    decision,
    payloadHash: payloadHashValue,
    finalPayloadHash: decision === 'REJECT' ? null : finalPayloadHash,
    feedbackHash: rejectionFeedback ? feedbackHash(rejectionFeedback) : null,
    policyVersion: 7,
    signedAt: new Date().toISOString(),
    nonce: 'nonce'
  };
  const signature = signEcdsaP256(o.key.privateJwk, decisionSigningInput(decisionObject));
  return {
    requestId: o.requestId,
    tenantId: o.tenantId,
    status: o.status,
    payloadHash: payloadHashValue,
    finalPayload: o.tamperFinalPayload ?? finalPayload,
    finalPayloadHash,
    rejectionFeedback,
    policyVersion: 7,
    signatures: [
      {
        userId: o.userId,
        deviceId: 'dev_A',
        keyId: 'dev_A:STRONG',
        publicJwk: o.key.publicJwk,
        decisionObject,
        signature,
        timestamp: decisionObject.signedAt
      }
    ],
    deviceKeyDirectory: signedDirectory(o.tenantId, [
      { keyId: 'dev_A:STRONG', userId: o.userId, class: 'STRONG', publicJwk: o.key.publicJwk, revoked: false }
    ])
  };
}

function signedDirectory(tenantId: string, keys: DeviceKeyDirectory['keys']): DeviceKeyDirectory {
  const signature = signEd25519(SERVER_KEY.privateKey, directorySigningInput({ tenantId, version: 1, keys }));
  return { tenantId, version: 1, keys, keyId: SERVER_KEY_ID, signature };
}

class MockTransport implements AithorizedTransport {
  createCalls: { body: CreateRequestBody; key: string }[] = [];
  observationsCalls: ObservationsBatch[] = [];
  executionCalls: { id: string; report: ExecutionReport }[] = [];
  bundleValue: DecisionBundle | null = null;
  policyBundleValue: PolicyBundle | null = null;
  private createImpl: (body: CreateRequestBody, key: string) => Promise<CreateResult> | CreateResult;
  private eventsImpl: (id: string, last?: string) => AgentEvent[];

  constructor(options: {
    create?: (body: CreateRequestBody, key: string) => Promise<CreateResult> | CreateResult;
    events?: (id: string, last?: string) => AgentEvent[];
    bundle?: DecisionBundle;
    policyBundle?: PolicyBundle | null;
  }) {
    this.createImpl = options.create ?? (() => {
      throw new Error('no create behavior configured');
    });
    this.eventsImpl = options.events ?? (() => []);
    this.bundleValue = options.bundle ?? null;
    this.policyBundleValue = options.policyBundle ?? null;
  }

  async createRequest(body: CreateRequestBody, key: string): Promise<CreateResult> {
    this.createCalls.push({ body, key });
    return this.createImpl(body, key);
  }
  async *events(id: string, last?: string): AsyncGenerator<AgentEvent, void, unknown> {
    for (const event of this.eventsImpl(id, last)) yield event;
  }
  async decisionBundle(_id: string): Promise<DecisionBundle> {
    if (!this.bundleValue) throw new Error('no bundle configured');
    return this.bundleValue;
  }
  async reportExecution(id: string, report: ExecutionReport): Promise<void> {
    this.executionCalls.push({ id, report });
  }
  async policyBundle(): Promise<PolicyBundle | null> {
    return this.policyBundleValue;
  }
  async observations(batch: ObservationsBatch): Promise<void> {
    this.observationsCalls.push(batch);
  }
}

function isoIn(ms: number): string {
  return new Date(Date.now() + ms).toISOString();
}

function pending(id: string): AgentEvent {
  return { event: 'pending', id: '1', data: { id, status: 'PENDING' } };
}
function resolved(status: RequestStatus): AgentEvent {
  return { event: 'resolved', id: '2', data: { status } };
}

function makeAz(transport: AithorizedTransport, fixture: PolicyFixture): Aithorized {
  return new Aithorized({
    agentKey: 'ak_test_x',
    agentId: 'agt_T',
    tenantId: 'ten_T',
    pinnedPolicyKey: fixture.pinnedKey,
    clockSkewAllowanceMs: 0,
    transport
  });
}

const TENANT = 'ten_T';
const REQ = 'req_T';

describe('@aithorized/sdk guard lifecycle', () => {
  it('C-07: never executes when the key directory is not signed by the pinned server key', async () => {
    const devKeys = deviceKeys();
    const fixture = makePolicyBundle(RULES);
    const genuine = makeBundle({ status: 'APPROVED', payload: { chargeId: 'ch_1', amount: 45000 }, userId: 'usr_A', key: devKeys, tenantId: TENANT, requestId: REQ });
    // A compromised backend lists its own key and signs the directory with a key the SDK does not pin.
    const attacker = generateKeyPairSync('ed25519');
    const keys = genuine.deviceKeyDirectory.keys;
    const forgedDirectories: DeviceKeyDirectory[] = [
      { version: 1, keys },
      { tenantId: TENANT, version: 1, keys, keyId: SERVER_KEY_ID, signature: signEd25519(attacker.privateKey, directorySigningInput({ tenantId: TENANT, version: 1, keys })) }
    ];
    for (const deviceKeyDirectory of forgedDirectories) {
      const mock = new MockTransport({
        create: () => ({ id: REQ, status: 'PENDING', riskLevel: 'HIGH', approversRequired: 1, payloadHash: genuine.payloadHash, createdAt: isoIn(0), expiresAt: isoIn(300_000) }),
        events: () => [pending(REQ), resolved('APPROVED')],
        bundle: { ...genuine, deviceKeyDirectory },
        policyBundle: fixture.bundle
      });
      let ran = false;
      const refund = makeAz(mock, fixture).withApproval({ action: 'stripe.refund' }, async () => {
        ran = true;
        return 'done';
      });
      const error = await refund({ chargeId: 'ch_1', amount: 45000 }).catch((e: unknown) => e);
      expect(error).toBeInstanceOf(AithorizedVerificationError);
      expect(String((error as Error).message)).toContain('DIRECTORY_UNVERIFIED');
      expect(ran).toBe(false);
    }
  });

  it('approve: executes the final payload and reports success', async () => {
    const devKeys = deviceKeys();
    const fixture = makePolicyBundle(RULES);
    const bundle = makeBundle({ status: 'APPROVED', payload: { chargeId: 'ch_1', amount: 45000 }, userId: 'usr_A', key: devKeys, tenantId: TENANT, requestId: REQ });
    const mock = new MockTransport({
      create: () => ({ id: REQ, status: 'PENDING', riskLevel: 'HIGH', approversRequired: 1, payloadHash: bundle.payloadHash, createdAt: isoIn(0), expiresAt: isoIn(300_000) }),
      events: () => [pending(REQ), resolved('APPROVED')],
      bundle,
      policyBundle: fixture.bundle
    });
    let ran: unknown;
    const refund = makeAz(mock, fixture).withApproval(
      { action: 'stripe.refund' },
      async (args: { chargeId: string; amount: number }) => {
        ran = args;
        return 'done';
      }
    );
    const result = await refund({ chargeId: 'ch_1', amount: 45000 });
    expect(result).toBe('done');
    expect(ran).toEqual({ chargeId: 'ch_1', amount: 45000 });
    expect(mock.createCalls).toHaveLength(1);
    expect(mock.executionCalls).toHaveLength(1);
    expect(mock.executionCalls[0]?.report.outcome).toBe('SUCCESS');
  });

  it('modified: returns the edited final payload and the changed paths', async () => {
    const keys = deviceKeys();
    const payload = { chargeId: 'ch_1', amount: 45000 };
    const finalPayload = { chargeId: 'ch_1', amount: 20000 };
    const bundle = makeBundle({ status: 'MODIFIED_APPROVED', payload, finalPayload, userId: 'usr_A', key: keys, tenantId: TENANT, requestId: REQ });
    const fixture = makePolicyBundle(RULES);
    const mock = new MockTransport({
      create: () => ({ id: REQ, status: 'PENDING', riskLevel: 'HIGH', approversRequired: 1, payloadHash: bundle.payloadHash, createdAt: isoIn(0), expiresAt: isoIn(300_000) }),
      events: () => [pending(REQ), resolved('MODIFIED_APPROVED')],
      bundle,
      policyBundle: fixture.bundle
    });
    const outcome = await makeAz(mock, fixture).guard('stripe.refund', payload, {
      editableFields: [{ path: '/amount', type: 'integer', max: 45000 }]
    });
    expect(outcome.decision).toBe('MODIFIED_APPROVED');
    expect(outcome.finalArgs).toEqual(finalPayload);
    expect(outcome.modifiedPaths).toContain('/amount');
  });

  it('rejected: throws with the human feedback and never executes', async () => {
    const keys = deviceKeys();
    const feedback = 'Take a backup of the orders table first.';
    const bundle = makeBundle({ status: 'REJECTED', payload: { q: 1 }, rejectionFeedback: feedback, userId: 'usr_A', key: keys, tenantId: TENANT, requestId: REQ });
    const fixture = makePolicyBundle(RULES);
    const mock = new MockTransport({
      create: () => ({ id: REQ, status: 'PENDING', riskLevel: 'CRITICAL', approversRequired: 1, payloadHash: bundle.payloadHash, createdAt: isoIn(0), expiresAt: isoIn(300_000) }),
      events: () => [pending(REQ), resolved('REJECTED')],
      bundle,
      policyBundle: fixture.bundle
    });
    let ran = false;
    const az = makeAz(mock, fixture);
    const op = az.withApproval({ action: 'sql.execute' }, async () => {
      ran = true;
    });
    await expect(op({ q: 1 })).rejects.toBeInstanceOf(AithorizedRejectedError);
    await expect(op({ q: 1 })).rejects.toMatchObject({ feedback });
    expect(ran).toBe(false);
    expect(mock.executionCalls).toHaveLength(0);
  });

  it('expired: the local deadline fires and nothing is executed', async () => {
    const fixture = makePolicyBundle(RULES);
    const mock = new MockTransport({
      create: () => ({ id: REQ, status: 'PENDING', riskLevel: 'HIGH', approversRequired: 1, payloadHash: 'sha256:x', createdAt: isoIn(0), expiresAt: isoIn(40) }),
      events: () => [pending(REQ)],
      policyBundle: fixture.bundle
    });
    let ran = false;
    const az = makeAz(mock, fixture);
    const op = az.withApproval({ action: 'stripe.refund' }, async () => {
      ran = true;
    });
    await expect(op({ chargeId: 'ch_1', amount: 1 })).rejects.toMatchObject({
      name: 'AithorizedExpiredError',
      permissionHint: {
        reason: 'APPROVAL_RULE',
        ruleId: 'refund',
        riskLevel: 'HIGH',
        argKeys: ['chargeId', 'amount']
      },
      message: expect.stringContaining('Tool `stripe.refund` (args: chargeId, amount) matched rule `refund`')
    });
    expect(ran).toBe(false);
  });

  it('local DENY rule: throws immediately without contacting the backend', async () => {
    const fixture = makePolicyBundle(RULES);
    const mock = new MockTransport({ policyBundle: fixture.bundle });
    const az = makeAz(mock, fixture);
    await expect(az.guard('dangerous.op', {})).rejects.toBeInstanceOf(AithorizedDeniedError);
    expect(mock.createCalls).toHaveLength(0);
  });

  it('ALLOW: runs the function directly, no request is created', async () => {
    const fixture = makePolicyBundle(RULES);
    const mock = new MockTransport({ policyBundle: fixture.bundle });
    let ran: unknown;
    const az = makeAz(mock, fixture);
    const op = az.withApproval({ action: 'safe.op' }, async (args: unknown) => {
      ran = args;
      return 42;
    });
    await expect(op({ ok: true })).resolves.toBe(42);
    expect(ran).toEqual({ ok: true });
    expect(mock.createCalls).toHaveLength(0);
  });

  it('OBSERVE: runs the function and queues a shadow observation', async () => {
    const fixture = makePolicyBundle(RULES);
    const mock = new MockTransport({ policyBundle: fixture.bundle });
    let ran = false;
    const az = makeAz(mock, fixture);
    const op = az.withApproval({ action: 'shadow.op' }, async () => {
      ran = true;
      return 'ok';
    });
    await expect(op({ query: 'SELECT 1' })).resolves.toBe('ok');
    expect(ran).toBe(true);
    await az.flushObservations();
    expect(mock.observationsCalls).toHaveLength(1);
    expect(mock.observationsCalls[0]?.observations[0]?.tool).toBe('shadow.op');
    expect(mock.createCalls).toHaveLength(0);
  });

  it('5xx on create: retries with the same Idempotency-Key then succeeds', async () => {
    const devKeys = deviceKeys();
    const bundle = makeBundle({ status: 'APPROVED', payload: { chargeId: 'ch_1' }, userId: 'usr_A', key: devKeys, tenantId: TENANT, requestId: REQ });
    const fixture = makePolicyBundle(RULES);
    let attempts = 0;
    const mock = new MockTransport({
      create: () => {
        attempts += 1;
        if (attempts < 3) throw new AithorizedHttpError(503, 'UNAVAILABLE', 'server error');
        return { id: REQ, status: 'PENDING', riskLevel: 'HIGH', approversRequired: 1, payloadHash: bundle.payloadHash, createdAt: isoIn(0), expiresAt: isoIn(300_000) };
      },
      events: () => [pending(REQ), resolved('APPROVED')],
      bundle,
      policyBundle: fixture.bundle
    });
    const outcome = await makeAz(mock, fixture).guard('stripe.refund', { chargeId: 'ch_1' });
    expect(outcome.decision).toBe('APPROVED');
    expect(mock.createCalls).toHaveLength(3);
    const keys = mock.createCalls.map((c) => c.key);
    expect(new Set(keys).size).toBe(1);
  });

  it('kill switch on create (423): throws AithorizedKillSwitchError', async () => {
    const fixture = makePolicyBundle(RULES);
    const mock = new MockTransport({
      create: () => {
        throw new AithorizedHttpError(423, 'KILL_SWITCH_ACTIVE', 'kill switch');
      },
      policyBundle: fixture.bundle
    });
    await expect(makeAz(mock, fixture).guard('stripe.refund', { chargeId: 'ch_1' })).rejects.toBeInstanceOf(
      AithorizedKillSwitchError
    );
    expect(mock.createCalls).toHaveLength(1);
  });

  it('suspended workspace on create (403): throws AithorizedSuspendedError and does not retry', async () => {
    const fixture = makePolicyBundle(RULES);
    const mock = new MockTransport({
      create: () => {
        throw new AithorizedHttpError(403, 'TENANT_SUSPENDED', 'this account is suspended');
      },
      policyBundle: fixture.bundle
    });
    await expect(makeAz(mock, fixture).guard('stripe.refund', { chargeId: 'ch_1' })).rejects.toBeInstanceOf(AithorizedSuspendedError);
    expect(mock.createCalls).toHaveLength(1);
  });

  it('circuit broken on resolve (423): throws AithorizedCircuitBrokenError', async () => {
    const keys = deviceKeys();
    const bundle = makeBundle({ status: 'CIRCUIT_BROKEN', payload: { chargeId: 'ch_1' }, userId: 'usr_A', key: keys, tenantId: TENANT, requestId: REQ });
    const fixture = makePolicyBundle(RULES);
    const mock = new MockTransport({
      create: () => ({ id: REQ, status: 'PENDING', riskLevel: 'HIGH', approversRequired: 1, payloadHash: bundle.payloadHash, createdAt: isoIn(0), expiresAt: isoIn(300_000) }),
      events: () => [pending(REQ), resolved('CIRCUIT_BROKEN')],
      bundle,
      policyBundle: fixture.bundle
    });
    await expect(makeAz(mock, fixture).guard('stripe.refund', { chargeId: 'ch_1' })).rejects.toBeInstanceOf(
      AithorizedCircuitBrokenError
    );
  });

  it('tampered final payload: bundle verification fails closed, nothing executes', async () => {
    const keys = deviceKeys();
    const payload = { chargeId: 'ch_1', amount: 45000 };
    // finalPayload no longer matches finalPayloadHash (tampered amount).
    const bundle = makeBundle({ status: 'MODIFIED_APPROVED', payload, finalPayload: { chargeId: 'ch_1', amount: 45000 }, userId: 'usr_A', key: keys, tenantId: TENANT, requestId: REQ, tamperFinalPayload: { chargeId: 'ch_1', amount: 99999 } });
    const fixture = makePolicyBundle(RULES);
    const mock = new MockTransport({
      create: () => ({ id: REQ, status: 'PENDING', riskLevel: 'HIGH', approversRequired: 1, payloadHash: bundle.payloadHash, createdAt: isoIn(0), expiresAt: isoIn(300_000) }),
      events: () => [pending(REQ), resolved('MODIFIED_APPROVED')],
      bundle,
      policyBundle: fixture.bundle
    });
    let ran = false;
    const az = makeAz(mock, fixture);
    const op = az.withApproval(
      { action: 'stripe.refund', editableFields: [{ path: '/amount', type: 'integer', max: 999999 }] },
      async () => {
        ran = true;
      }
    );
    await expect(op(payload)).rejects.toBeInstanceOf(AithorizedVerificationError);
    expect(ran).toBe(false);
  });

  it('policy bundle verification: a valid signed bundle yields a non-degraded policy', async () => {
    const fixture = makePolicyBundle(RULES);
    const mock = new MockTransport({ policyBundle: fixture.bundle });
    const az = makeAz(mock, fixture);
    const outcome = await az.guard('safe.op', {});
    expect(outcome.decision).toBe('ALLOW');
    expect(outcome.degraded).toBe(false);
  });

  it('C-06: during a key rotation, accepts a bundle signed by any pinned key and degrades for a key not pinned', async () => {
    const fixture = makePolicyBundle(RULES);
    const next = generateKeyPairSync('ed25519');
    const nextPub = next.publicKey.export({ format: 'jwk' }) as { x: string };
    const incoming = { keyId: 'policy-key-2', publicKeyJwk: { kty: 'OKP' as const, crv: 'Ed25519' as const, x: nextPub.x } };
    const effective = (pinned: Parameters<typeof makeAz>[1]['pinnedKey'][]) =>
      new PolicySource(new MockTransport({ policyBundle: fixture.bundle }), pinned, null, () => Date.now()).getEffective();

    // Outgoing and incoming key pinned: the bundle (signed with the outgoing key) still verifies.
    expect((await effective([incoming, fixture.pinnedKey])).degraded).not.toBe(true);
    // Only the incoming key pinned: the old signature no longer counts, the SDK fails closed (degraded policy).
    expect((await effective([incoming])).degraded).toBe(true);
  });

  it('AUTO_RULE: enforces maxUses with a local monotonic counter, escalating to approval once the budget is spent', async () => {
    const devKeys = deviceKeys();
    const payload = { chargeId: 'ch_1' };
    const bundle = makeBundle({ status: 'APPROVED', payload, userId: 'usr_A', key: devKeys, tenantId: TENANT, requestId: REQ });
    const fixture = makeAutoPolicyFixture();
    const mock = new MockTransport({
      create: () => ({ id: REQ, status: 'PENDING', riskLevel: 'MEDIUM', approversRequired: 1, payloadHash: bundle.payloadHash, createdAt: isoIn(0), expiresAt: isoIn(300_000) }),
      events: () => [pending(REQ), resolved('APPROVED')],
      bundle,
      policyBundle: fixture.bundle
    });
    const az = makeAz(mock, fixture);

    // Two calls within the budget: auto-approved locally, no request created.
    for (let i = 0; i < 2; i++) {
      const outcome = await az.guard('auto.tool', payload);
      expect(outcome.decision).toBe('ALLOW');
    }
    expect(mock.createCalls).toHaveLength(0);

    // Third call: the budget is exhausted, so the call escalates to human approval.
    const third = await az.guard('auto.tool', payload);
    expect(third.decision).toBe('APPROVED');
    expect(mock.createCalls).toHaveLength(1);
  });
});
