import { describe, expect, it } from 'vitest';
import { activePause, assertPauseLimits, MAX_PAUSE_MS } from '../src/policy/pause.js';
import { mergePolicies } from '../src/policy/merge.js';
import { loadPolicyYaml } from '../src/policy/load.js';
import type { EffectivePolicy, PolicyBundle } from '../src/policy/types.js';

const NOW = Date.parse('2026-11-30T12:00:00Z');
const inHours = (h: number) => new Date(NOW + h * 3_600_000).toISOString();

const bundle = (pause?: PolicyBundle['pause']): PolicyBundle => ({
  version: 3,
  defaults: { unmatched: 'REQUIRE_APPROVAL', ttlSeconds: 300 },
  rules: [{ id: 'deny-rm', match: { tool: 'Bash' }, effect: 'DENY' }],
  autoRules: [],
  signature: 'sig',
  keyId: 'policy-v1',
  ...(pause ? { pause } : {})
});

describe('signed pause (T-30)', () => {
  it('applies from a valid bundle until it ends', () => {
    const eff = mergePolicies(null, bundle({ id: 'pau_1', until: inHours(1) }), { bundleState: 'valid' });
    expect(activePause(eff, 'agt_1', NOW)?.id).toBe('pau_1');
    expect(activePause(eff, 'agt_1', NOW + 3_600_000)).toBeUndefined();
  });

  it('is dropped from a stale, invalid or missing bundle (fail closed)', () => {
    const b = bundle({ id: 'pau_1', until: inHours(1) });
    for (const bundleState of ['stale', 'invalid', 'missing'] as const) {
      const eff = mergePolicies(null, bundleState === 'stale' ? b : null, { bundleState });
      expect(activePause(eff, 'agt_1', NOW), bundleState).toBeUndefined();
    }
  });

  it('cannot come from a local policy merged on top', () => {
    const local = { defaults: { unmatched: 'REQUIRE_APPROVAL' as const, ttlSeconds: 300 }, rules: [], pause: { id: 'x', until: inHours(1) } };
    const eff = mergePolicies(local as never, bundle(), { bundleState: 'valid' });
    expect(activePause(eff, 'agt_1', NOW)).toBeUndefined();
  });

  it('is never accepted in a policy document (YAML, dashboard, local policy)', () => {
    const yaml = `defaults:\n  unmatched: ALLOW\n  ttlSeconds: 300\nrules: []\npause:\n  id: p\n  until: "${inHours(1)}"\n`;
    expect(() => loadPolicyYaml(yaml)).toThrow();
  });

  it('respects agentIds, and an agent-scoped pause does not cover a caller with no agent id', () => {
    const eff: EffectivePolicy = { ...mergePolicies(null, bundle(), { bundleState: 'valid' }), pause: { id: 'p', until: inHours(1), agentIds: ['agt_1'] } };
    expect(activePause(eff, 'agt_1', NOW)).toBeDefined();
    expect(activePause(eff, 'agt_2', NOW)).toBeUndefined();
    expect(activePause(eff, undefined, NOW)).toBeUndefined();
  });

  it('limits: until valid, in the future, at most 24 h away', () => {
    expect(() => assertPauseLimits({ until: inHours(1) }, NOW)).not.toThrow();
    expect(() => assertPauseLimits({ until: new Date(NOW + MAX_PAUSE_MS).toISOString() }, NOW)).not.toThrow();
    expect(() => assertPauseLimits({ until: inHours(25) }, NOW)).toThrow(/24 hours/);
    expect(() => assertPauseLimits({ until: inHours(-1) }, NOW)).toThrow(/future/);
    expect(() => assertPauseLimits({ until: 'soon' }, NOW)).toThrow(/invalid/);
    expect(() => assertPauseLimits({ until: inHours(1), mode: 'AUTO_APPROVE', includeCritical: false }, NOW)).not.toThrow();
    expect(() => assertPauseLimits({ until: inHours(1), mode: 'AUTO_DENY' }, NOW)).not.toThrow();
    expect(() => assertPauseLimits({ until: inHours(1), mode: 'BOGUS' as never }, NOW)).toThrow(/invalid mode/);
  });
});
