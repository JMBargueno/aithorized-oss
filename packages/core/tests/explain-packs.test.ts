import { describe, expect, it } from 'vitest';
import {
  POLICY_PACKS,
  applyPolicyPack,
  explainEvaluation,
  getPolicyPack,
  simulatePolicy,
  type EffectivePolicy
} from '../src/index.js';

const basePolicy: EffectivePolicy = {
  version: 1,
  defaults: { unmatched: 'ALLOW', ttlSeconds: 300 },
  rules: [
    {
      id: 'deny-rm-root',
      name: 'Block root delete',
      match: { tool: 'bash', command: { tools: ['rm'], paths: ['/etc/*'] } },
      effect: 'DENY'
    },
    {
      id: 'approve-git-push',
      name: 'Approve git push',
      match: { tool: 'bash', command: { tools: ['git'], subcommands: ['push'] } },
      effect: 'REQUIRE_APPROVAL',
      riskLevel: 'HIGH'
    }
  ],
  autoRules: []
};

describe('explainEvaluation', () => {
  it('returns matched rule trace and commandAnalysis for shell commands', () => {
    const explanation = explainEvaluation(basePolicy, {
      tool: 'bash',
      args: { command: 'git push --force origin main' },
      nowMs: 1_700_000_000_000
    });

    expect(explanation.result.effect).toBe('REQUIRE_APPROVAL');
    expect(explanation.result.ruleId).toBe('approve-git-push');
    expect(explanation.commandAnalysis?.tools.map((t) => t.name)).toContain('git');
    expect(explanation.traces).toHaveLength(2);
    expect(explanation.traces.find((t) => t.ruleId === 'approve-git-push')?.matched).toBe(true);
    expect(explanation.traces.find((t) => t.ruleId === 'deny-rm-root')?.matched).toBe(false);
  });
});

describe('simulatePolicy', () => {
  it('computes transition matrix between current and candidate policy', () => {
    const candidate: EffectivePolicy = {
      ...basePolicy,
      defaults: { unmatched: 'REQUIRE_APPROVAL', ttlSeconds: 300 }
    };
    const summary = simulatePolicy(basePolicy, candidate, [
      { id: '1', input: { tool: 'bash', args: { command: 'git push origin main' }, nowMs: 1_700_000_000_000 } },
      { id: '2', input: { tool: 'http.post', args: { url: 'https://example.com' }, nowMs: 1_700_000_000_000 } }
    ]);

    expect(summary.total).toBe(2);
    expect(summary.unchanged).toBe(1);
    expect(summary.changed).toBe(1);
    expect(summary.transitions.find((t) => t.from === 'ALLOW' && t.to === 'REQUIRE_APPROVAL')?.count).toBe(1);
  });
});

describe('POLICY_PACKS', () => {
  it('exposes all 4 curated packs and applies them in enforce or observe mode', () => {
    expect(POLICY_PACKS.map((p) => p.id)).toEqual(['coding-agent', 'devops', 'fintech', 'database']);
    expect(getPolicyPack('coding-agent')?.rules.length).toBeGreaterThan(0);

    const emptyDoc = { version: 1, defaults: { unmatched: 'ALLOW' as const, ttlSeconds: 300 }, rules: [] };
    const enforced = applyPolicyPack(emptyDoc, 'fintech', { mode: 'enforce' });
    expect(enforced.addedRuleIds.length).toBe(3);
    expect(enforced.policy.rules.some((r) => r.effect === 'REQUIRE_APPROVAL')).toBe(true);

    const observed = applyPolicyPack(emptyDoc, 'database', { mode: 'observe' });
    expect(observed.policy.rules.every((r) => r.effect === 'OBSERVE')).toBe(true);
  });
});
