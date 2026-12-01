import { describe, expect, it } from 'vitest';
import { evaluatePolicy, mergePolicies, PolicyError, type EffectivePolicy, type PolicyDocument, type PolicyBundle } from '../src/index.js';
import { loadVector } from '../src/vectors.js';

interface EvalVector {
  name: string;
  input: {
    tool: string;
    args?: Record<string, unknown>;
    agentId?: string;
    environment?: string;
    nowMs: number;
  };
  flags: { killSwitchActive?: boolean; breakerState?: 'ACTIVE' | 'FROZEN' };
  expected: Record<string, unknown>;
}

describe('deterministic policy evaluation (docs/02 section 3.4)', () => {
  const { policy, vectors } = loadVector<{ policy: EffectivePolicy; vectors: EvalVector[] }>('policy-eval');

  for (const vector of vectors) {
    it(vector.name, () => {
      const result = evaluatePolicy(policy, vector.input, vector.flags);
      for (const [key, expectedValue] of Object.entries(vector.expected)) {
        expect((result as unknown as Record<string, unknown>)[key], `${vector.name}: ${key}`).toBe(expectedValue);
      }
    });
  }
});

describe('local merge can only make policy stricter (FR-1.1)', () => {
  const baseBundle: PolicyBundle = {
    version: 1,
    defaults: { unmatched: 'ALLOW', ttlSeconds: 300 },
    rules: [
      {
        id: 'refund-large',
        match: { tool: 'stripe.refund', args: { amount: { gt: 10000 } } },
        effect: 'REQUIRE_APPROVAL',
        riskLevel: 'HIGH'
      },
      { id: 'safe', match: { tool: 'safe.op' }, effect: 'ALLOW' }
    ],
    autoRules: [],
    signature: 'x',
    keyId: 'k'
  };

  it('local DENY on an existing rule wins', () => {
    const local: PolicyDocument = {
      defaults: { unmatched: 'ALLOW', ttlSeconds: 300 },
      rules: [{ id: 'refund-large', match: { tool: 'stripe.refund' }, effect: 'DENY' as const }]
    };
    const effective = mergePolicies(local, baseBundle, { bundleState: 'valid' });
    const deny = effective.rules.find((r) => r.id === 'refund-large')!;
    expect(deny.effect).toBe('DENY');
  });

  it('local can lower ttl and raise approversRequired', () => {
    const local: PolicyDocument = {
      defaults: { unmatched: 'ALLOW', ttlSeconds: 300 },
      rules: [
        {
          id: 'refund-large',
          match: { tool: 'stripe.refund', args: { amount: { gt: 10000 } } },
          effect: 'REQUIRE_APPROVAL',
          riskLevel: 'HIGH',
          ttlSeconds: 60,
          approversRequired: 2
        }
      ]
    };
    const effective = mergePolicies(local, baseBundle, { bundleState: 'valid' });
    const rule = effective.rules.find((r) => r.id === 'refund-large')!;
    expect(rule.ttlSeconds).toBe(60);
    expect(rule.approversRequired).toBe(2);
  });

  it('local cannot add a non-strict rule for a new tool', () => {
    const local: PolicyDocument = {
      defaults: { unmatched: 'ALLOW', ttlSeconds: 300 },
      rules: [{ id: 'new-allow', match: { tool: 'brand.new.op' }, effect: 'ALLOW' as const }]
    };
    expect(() => mergePolicies(local, baseBundle, { bundleState: 'valid' })).toThrowError(PolicyError);
    try {
      mergePolicies(local, baseBundle, { bundleState: 'valid' });
    } catch (err) {
      expect((err as PolicyError).code).toBe('MERGE_NOT_STRICT');
    }
  });

  it('local can add a stricter rule for a new tool', () => {
    const local: PolicyDocument = {
      defaults: { unmatched: 'ALLOW', ttlSeconds: 300 },
      rules: [{ id: 'new-deny', match: { tool: 'brand.new.op' }, effect: 'DENY' as const }]
    };
    const effective = mergePolicies(local, baseBundle, { bundleState: 'valid' });
    expect(effective.rules.find((r) => r.id === 'new-deny')?.effect).toBe('DENY');
  });

  it('local defaults can only move towards REQUIRE_APPROVAL', () => {
    const local: PolicyDocument = {
      defaults: { unmatched: 'REQUIRE_APPROVAL', ttlSeconds: 300 },
      rules: []
    };
    const effective = mergePolicies(local, baseBundle, { bundleState: 'valid' });
    expect(effective.defaults.unmatched).toBe('REQUIRE_APPROVAL');
  });
});

describe('degradation (fail-closed)', () => {
  const bundle: PolicyBundle = {
    version: 1,
    defaults: { unmatched: 'ALLOW', ttlSeconds: 300 },
    rules: [
      { id: 'r-allow', match: { tool: 'safe.op' }, effect: 'ALLOW' },
      { id: 'r-observe', match: { tool: 'shadow.op' }, effect: 'OBSERVE' },
      { id: 'r-approve', match: { tool: 'risk.op' }, effect: 'REQUIRE_APPROVAL', riskLevel: 'LOW' },
      { id: 'r-deny', match: { tool: 'blocked.op' }, effect: 'DENY' }
    ],
    autoRules: [
      {
        id: 'ar',
        match: { tool: 'risk.op' },
        maxRiskLevel: 'MEDIUM',
        expiresAt: '2030-01-01T00:00:00.000Z'
      }
    ],
    signature: 'x',
    keyId: 'k'
  };

  it('stale bundle: every non-DENY rule becomes REQUIRE_APPROVAL CRITICAL', () => {
    const effective = mergePolicies(null, bundle, { bundleState: 'stale' });
    expect(effective.degraded).toBe(true);
    expect(effective.degradeReason).toBe('STALE');
    for (const id of ['r-allow', 'r-observe', 'r-approve']) {
      const rule = effective.rules.find((r) => r.id === id)!;
      expect(rule.effect).toBe('REQUIRE_APPROVAL');
      expect(rule.riskLevel).toBe('CRITICAL');
    }
    expect(effective.rules.find((r) => r.id === 'r-deny')!.effect).toBe('DENY');
    expect(effective.autoRules).toEqual([]);
    expect(effective.defaults.unmatched).toBe('REQUIRE_APPROVAL');

    const now = Date.parse('2026-11-27T10:00:00Z');
    expect(evaluatePolicy(effective, { tool: 'safe.op', nowMs: now }).effect).toBe('REQUIRE_APPROVAL');
    // Auto-rules must be inert when degraded.
    const risky = evaluatePolicy(effective, { tool: 'risk.op', nowMs: now });
    expect(risky.effect).toBe('REQUIRE_APPROVAL');
    expect(risky.riskLevel).toBe('CRITICAL');
  });

  it('missing bundle: strictest local policy', () => {
    const local: PolicyDocument = {
      defaults: { unmatched: 'ALLOW', ttlSeconds: 300 },
      rules: [{ id: 'local-approve', match: { tool: 'risk.op' }, effect: 'REQUIRE_APPROVAL', riskLevel: 'LOW' }],
      autoRules: [
        {
          id: 'ar-local',
          match: { tool: 'risk.op' },
          maxRiskLevel: 'MEDIUM',
          expiresAt: '2030-01-01T00:00:00.000Z'
        }
      ]
    };
    const effective = mergePolicies(local, null, { bundleState: 'missing' });
    expect(effective.degraded).toBe(true);
    expect(effective.degradeReason).toBe('MISSING');
    const now = Date.parse('2026-11-27T10:00:00Z');
    const result = evaluatePolicy(effective, { tool: 'risk.op', nowMs: now });
    expect(result.effect).toBe('REQUIRE_APPROVAL');
    expect(result.riskLevel).toBe('CRITICAL');
    expect(effective.autoRules).toEqual([]);
    expect(evaluatePolicy(effective, { tool: 'other.op', nowMs: now })).toMatchObject({
      effect: 'REQUIRE_APPROVAL',
      riskLevel: 'HIGH',
      degraded: true
    });
  });

  it('invalid bundle with no local policy: strict defaults only', () => {
    const effective = mergePolicies(null, null, { bundleState: 'invalid' });
    const now = Date.parse('2026-11-27T10:00:00Z');
    const result = evaluatePolicy(effective, { tool: 'anything.op', nowMs: now });
    expect(result.effect).toBe('REQUIRE_APPROVAL');
    expect(result.riskLevel).toBe('HIGH');
    expect(result.degraded).toBe(true);
  });

  it('evaluates ALLOW rules when defaults.unmatched is REQUIRE_APPROVAL, while DENY still wins', () => {
    const policy: EffectivePolicy = {
      defaults: { unmatched: 'REQUIRE_APPROVAL', ttlSeconds: 300 },
      rules: [
        { id: 'no-guardrail', match: { tool: '*', args: { path: { glob: '*.aithorized.json' } } }, effect: 'DENY' },
        { id: 'vault-allow', match: { tool: '*', args: { path: { glob: '/home/user/obsidian/AI/*' } } }, effect: 'ALLOW' }
      ],
      autoRules: []
    };
    const now = Date.parse('2026-11-27T10:00:00Z');
    expect(evaluatePolicy(policy, { tool: 'write_file', args: { path: '/home/user/obsidian/AI/notes.md' }, nowMs: now })).toMatchObject({
      effect: 'ALLOW',
      reason: 'ALLOW_RULE',
      ruleId: 'vault-allow'
    });
    expect(evaluatePolicy(policy, { tool: 'write_file', args: { path: '/home/user/obsidian/AI/.aithorized.json' }, nowMs: now })).toMatchObject({
      effect: 'DENY',
      reason: 'DENY_RULE',
      ruleId: 'no-guardrail'
    });
    expect(evaluatePolicy(policy, { tool: 'write_file', args: { path: '/etc/passwd' }, nowMs: now })).toMatchObject({
      effect: 'REQUIRE_APPROVAL',
      reason: 'DEFAULT'
    });
  });
});
