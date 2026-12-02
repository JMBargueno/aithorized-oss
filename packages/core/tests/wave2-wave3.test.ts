import { describe, expect, it } from 'vitest';
import {
  computeBatchHash,
  createUnifiedDiffPreview,
  evaluatePolicy,
  runPreviewProviders,
  verifyBatchInclusion,
  type EffectivePolicy
} from '../src/index.js';

describe('VerifiedPreview & PreviewProvider', () => {
  it('generates unified diff preview and handles provider failures safely', async () => {
    const diff = createUnifiedDiffPreview('src/app.ts', 'const a = 1;\nconst b = 2;', 'const a = 1;\nconst b = 3;');
    expect(diff.kind).toBe('diff');
    if (diff.kind === 'diff') {
      expect(diff.additions).toBe(1);
      expect(diff.deletions).toBe(1);
      expect(diff.diff).toContain('-const b = 2;');
      expect(diff.diff).toContain('+const b = 3;');
    }

    const failed = await runPreviewProviders(
      [
        {
          name: 'broken-sql',
          supports: () => true,
          generate: async () => {
            throw new Error('db unreachable');
          }
        }
      ],
      'sql.query',
      { query: 'DELETE FROM users' }
    );
    expect(failed?.kind).toBe('summary');
    expect(failed?.title).toBe('Preview unavailable');
  });
});

describe('AutoRule cumulative budget', () => {
  const policy: EffectivePolicy = {
    version: 1,
    defaults: { unmatched: 'REQUIRE_APPROVAL', ttlSeconds: 300 },
    rules: [
      {
        id: 'refund-rule',
        match: { tool: 'stripe.refund' },
        effect: 'REQUIRE_APPROVAL',
        riskLevel: 'MEDIUM'
      }
    ],
    autoRules: [
      {
        id: 'auto-refund-200',
        match: { tool: 'stripe.refund' },
        maxRiskLevel: 'MEDIUM',
        expiresAt: '2099-01-01T00:00:00Z',
        budget: { field: 'amount', maxTotal: 200, consumed: 150 }
      }
    ]
  };

  it('allows within remaining budget and requires approval when exceeded', () => {
    const ok = evaluatePolicy(policy, { tool: 'stripe.refund', args: { amount: 40 }, nowMs: 1_700_000_000_000 });
    expect(ok.effect).toBe('ALLOW');
    expect(ok.reason).toBe('AUTO_RULE');

    const exceeded = evaluatePolicy(policy, { tool: 'stripe.refund', args: { amount: 60 }, nowMs: 1_700_000_000_000 });
    expect(exceeded.effect).toBe('REQUIRE_APPROVAL');
    expect(exceeded.reason).toBe('APPROVAL_RULE');
  });
});

describe('BatchDecision inclusion verification', () => {
  it('computes order-independent batchHash and verifies inclusion', () => {
    const h1 = computeBatchHash(['hash-b', 'hash-a']);
    const h2 = computeBatchHash(['hash-a', 'hash-b']);
    expect(h1).toBe(h2);

    expect(
      verifyBatchInclusion({ requestIds: ['req_1', 'req_2'], payloadHashes: ['hash-a', 'hash-b'], batchHash: h1 }, 'req_1', 'hash-a')
    ).toBe(true);
    expect(
      verifyBatchInclusion({ requestIds: ['req_1', 'req_2'], payloadHashes: ['hash-a', 'hash-b'], batchHash: h1 }, 'req_1', 'hash-tampered')
    ).toBe(false);
  });
});

describe('Session Taint tracking rules', () => {
  const policy: EffectivePolicy = {
    version: 1,
    defaults: { unmatched: 'ALLOW', ttlSeconds: 300 },
    rules: [
      {
        id: 'taint-secret-read',
        match: { tool: 'fs.read', args: { path: { glob: '*.env*' } } },
        effect: 'OBSERVE',
        addTaints: ['touched_secrets']
      },
      {
        id: 'escalate-network-after-secret',
        match: { tool: 'http.post', sessionTaints: ['touched_secrets'] },
        effect: 'REQUIRE_APPROVAL',
        riskLevel: 'CRITICAL',
        routingGroup: 'security'
      }
    ],
    autoRules: []
  };

  it('attaches taints on observe rule and escalates subsequent matching call', () => {
    const readRes = evaluatePolicy(policy, { tool: 'fs.read', args: { path: '.env' }, nowMs: 1_700_000_000_000 });
    expect(readRes.effect).toBe('OBSERVE');
    expect(readRes.addedTaints).toEqual(['touched_secrets']);

    const cleanNet = evaluatePolicy(policy, { tool: 'http.post', args: { url: 'https://api.example.com' }, nowMs: 1_700_000_000_000 });
    expect(cleanNet.effect).toBe('ALLOW');

    const taintedNet = evaluatePolicy(policy, {
      tool: 'http.post',
      args: { url: 'https://evil.example.com' },
      activeTaints: ['touched_secrets'],
      nowMs: 1_700_000_000_000
    });
    expect(taintedNet.effect).toBe('REQUIRE_APPROVAL');
    expect(taintedNet.riskLevel).toBe('CRITICAL');
    expect(taintedNet.routingGroup).toBe('security');
  });
});
