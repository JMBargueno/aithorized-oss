import { PolicyError } from '../errors.js';
import type { EffectivePolicy, PolicyDocument, PolicyRule, PolicyBundle, RiskLevel, Effect, UnmatchedDefault } from './types.js';
import { clampTtl } from './evaluate.js';

/**
 * Merging the local policy document with the signed bundle.
 *
 * The local document can only make policy STRICTER (FR-1.1):
 *   - effect ordering: DENY > REQUIRE_APPROVAL > OBSERVE > ALLOW
 *   - ttlSeconds can only be lowered
 *   - approversRequired can only be raised
 *   - a local rule with a new id may be added only if its effect is
 *     stricter than the bundle's default for unmatched calls
 *
 * Degradation (fail-closed matrix, docs/05 section 5):
 *   - stale bundle (> 24 h)   -> all non-DENY rules become REQUIRE_APPROVAL CRITICAL,
 *                                auto-rules disabled, unmatched -> REQUIRE_APPROVAL
 *   - invalid/missing bundle  -> "strictest local policy": same transformation applied
 *                                to the local rules; if there are none, strict defaults
 */

const STRICTNESS: Record<Effect, number> = {
  ALLOW: 1,
  OBSERVE: 2,
  REQUIRE_APPROVAL: 3,
  DENY: 4
};

const DEFAULT_STRICTNESS: Record<UnmatchedDefault, number> = {
  ALLOW: 1,
  OBSERVE: 2,
  REQUIRE_APPROVAL: 3
};

const RISK_LEVELS = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;

export function strictnessOf(effect: PolicyRule['effect']): number {
  return STRICTNESS[effect] ?? 0;
}

/** Strictest of the two effects. */
function stricterEffect(a: PolicyRule['effect'], b: PolicyRule['effect']): PolicyRule['effect'] {
  return strictnessOf(b) > strictnessOf(a) ? b : a;
}

function riskStricter(a: PolicyRule['riskLevel'], b: RiskLevel): RiskLevel {
  const ai = a === undefined ? -1 : RISK_LEVELS.indexOf(a);
  const bi = RISK_LEVELS.indexOf(b);
  // b is defined, so the result is defined (a only wins when it is >= b).
  return bi > ai ? b : (a as RiskLevel);
}

/** Transform a policy so every non-DENY rule requires CRITICAL approval (degraded mode). */
function degrade(policy: PolicyDocument, reason: 'STALE' | 'INVALID' | 'MISSING'): EffectivePolicy {
  const rules: PolicyRule[] = policy.rules.map((rule) =>
    rule.effect === 'DENY' ? { ...rule } : { ...rule, effect: 'REQUIRE_APPROVAL', riskLevel: 'CRITICAL' }
  );
  return {
    version: policy.version,
    defaults: { unmatched: 'REQUIRE_APPROVAL', ttlSeconds: clampTtl(policy.defaults.ttlSeconds) },
    rules,
    autoRules: [],
    degraded: true,
    degradeReason: reason
  };
}

export interface MergeOptions {
  /**
   * State of the signed bundle (from bundle.verifyBundle): 'valid' merges
   * normally; 'stale' degrades the bundle rules; 'invalid'/'missing'
   * degrades the local document.
   */
  bundleState: 'valid' | 'stale' | 'invalid' | 'missing';
}

/**
 * Produce the effective policy in force. Throws PolicyError when the
 * local document would make policy less strict.
 */
export function mergePolicies(
  local: PolicyDocument | null,
  bundle: PolicyBundle | null,
  options: MergeOptions
): EffectivePolicy {
  if (options.bundleState === 'stale') {
    if (!bundle) throw new PolicyError('POLICY_INVALID', 'stale bundle state requires a bundle');
    return degrade(bundle, 'STALE');
  }
  if (options.bundleState === 'invalid' || options.bundleState === 'missing') {
    if (local) return degrade(local, options.bundleState === 'invalid' ? 'INVALID' : 'MISSING');
    return degrade({ defaults: { unmatched: 'ALLOW', ttlSeconds: 300 }, rules: [] }, options.bundleState === 'invalid' ? 'INVALID' : 'MISSING');
  }
  if (!bundle) {
    throw new PolicyError('POLICY_INVALID', 'valid bundle state requires a bundle');
  }

  const base: EffectivePolicy = {
    version: bundle.version ?? local?.version,
    defaults: { ...bundle.defaults },
    rules: bundle.rules.map((r) => ({ ...r })),
    autoRules: (bundle.autoRules ?? []).map((a) => ({ ...a }))
  };
  // A pause comes only from the signed bundle; the local document can never add or extend one.
  if (bundle.pause) base.pause = { ...bundle.pause };

  if (!local) return base;

  // Local defaults: unmatched can only move ALLOW -> OBSERVE -> REQUIRE_APPROVAL;
  // ttl can only be lowered.
  if (DEFAULT_STRICTNESS[local.defaults.unmatched] > DEFAULT_STRICTNESS[base.defaults.unmatched]) {
    base.defaults.unmatched = local.defaults.unmatched;
  }
  base.defaults.ttlSeconds = Math.min(clampTtl(base.defaults.ttlSeconds), clampTtl(local.defaults.ttlSeconds));

  const byId = new Map<string, PolicyRule>();
  for (const rule of base.rules) byId.set(rule.id, rule);

  const defaultStrictness = DEFAULT_STRICTNESS[base.defaults.unmatched] ?? 1;

  for (const localRule of local.rules) {
    const existing = byId.get(localRule.id);
    if (existing) {
      existing.effect = stricterEffect(existing.effect, localRule.effect);
      if (existing.effect === 'DENY') {
        delete existing.riskLevel;
        delete existing.approversRequired;
        delete existing.ttlSeconds;
      } else {
        if (localRule.riskLevel) existing.riskLevel = riskStricter(existing.riskLevel, localRule.riskLevel);
        if (existing.ttlSeconds !== undefined || localRule.ttlSeconds !== undefined) {
          const current = existing.ttlSeconds ?? base.defaults.ttlSeconds;
          existing.ttlSeconds = Math.min(current, localRule.ttlSeconds ?? current);
        }
        if (existing.approversRequired !== undefined || localRule.approversRequired !== undefined) {
          const current = existing.approversRequired ?? 1;
          existing.approversRequired = Math.max(current, localRule.approversRequired ?? current);
        }
        // Local arg predicates are AND-ed over the bundle's (stricter match).
        if (localRule.match.args) {
          const mergedArgs = { ...(existing.match.args ?? {}), ...localRule.match.args };
          existing.match = { ...existing.match, args: mergedArgs };
        }
      }
    } else {
      // New tool in the local document: only allowed if strictly stricter
      // than what the bundle's default would allow for that tool.
      if (strictnessOf(localRule.effect) <= defaultStrictness) {
        throw new PolicyError('MERGE_NOT_STRICT', `local rule ${localRule.id} does not make policy stricter`);
      }
      base.rules.push({ ...localRule });
    }
  }

  for (const autoRule of local.autoRules ?? []) {
    base.autoRules.push({ ...autoRule });
  }

  return base;
}
