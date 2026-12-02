import type {
  AutoRule,
  EffectivePolicy,
  EvalFlags,
  EvalInput,
  EvalResult,
  PolicyRule,
  RiskLevel
} from './types.js';
import { isOpaqueCommandInput, resolveArgPath, ruleMatches } from './match.js';
import { PolicyError } from '../errors.js';

/**
 * Deterministic policy evaluation (docs/02 section 3.4).
 *
 * Evaluation order: Kill Switch -> circuit breaker state -> DENY rules
 * -> active auto-approval rules -> REQUIRE_APPROVAL rules (first match
 * wins) -> OBSERVE -> default. DENY always beats everything below it.
 *
 * This function is pure: no I/O, no clock reads (now is injected).
 */

export const RISK_ORDER: Record<RiskLevel, number> = {
  LOW: 0,
  MEDIUM: 1,
  HIGH: 2,
  CRITICAL: 3
};

export const MIN_TTL_SECONDS = 30;
export const MAX_TTL_SECONDS = 3600;

export function clampTtl(ttlSeconds: number): number {
  if (!Number.isFinite(ttlSeconds) || !Number.isInteger(ttlSeconds)) {
    throw new PolicyError('POLICY_INVALID', `ttlSeconds must be an integer, got ${ttlSeconds}`);
  }
  return Math.min(Math.max(ttlSeconds, MIN_TTL_SECONDS), MAX_TTL_SECONDS);
}

function parseRfc3339(value: string): number {
  const ms = Date.parse(value);
  if (Number.isNaN(ms)) {
    throw new PolicyError('POLICY_INVALID', `invalid RFC 3339 timestamp: ${value}`);
  }
  return ms;
}

function ruleRisk(rule: PolicyRule): RiskLevel {
  if (!rule.riskLevel) {
    throw new PolicyError('POLICY_INVALID', `rule ${rule.id} of effect REQUIRE_APPROVAL requires riskLevel`);
  }
  return rule.riskLevel;
}

function ruleMatchesAutoRule(autoRule: AutoRule, input: EvalInput): boolean {
  if (isOpaqueCommandInput(input.args)) return false;
  if (!ruleMatches(autoRule.match, input, { strictAllow: true })) return false;
  if (autoRule.agentIds && autoRule.agentIds.length > 0) {
    if (!input.agentId || !autoRule.agentIds.includes(input.agentId)) return false;
  }
  if (autoRule.budget) {
    const resolved = resolveArgPath(input.args ?? {}, autoRule.budget.field);
    if (!resolved.found || typeof resolved.value !== 'number' || !Number.isFinite(resolved.value) || resolved.value < 0) {
      return false;
    }
    const nextTotal = (autoRule.budget.consumed ?? 0) + resolved.value;
    if (nextTotal > autoRule.budget.maxTotal) return false;
  }
  // Auto-rules can never cover CRITICAL risk (enforced at the call site).
  return true;
}

function autoRuleActive(autoRule: AutoRule, nowMs: number): boolean {
  if (nowMs >= parseRfc3339(autoRule.expiresAt)) return false;
  if (autoRule.maxUses !== undefined && (autoRule.uses ?? 0) >= autoRule.maxUses) return false;
  return true;
}

function firstMatchingRule(rules: PolicyRule[], predicate: (rule: PolicyRule) => boolean): PolicyRule | undefined {
  for (const rule of rules) {
    if (predicate(rule)) return rule;
  }
  return undefined;
}

/**
 * Evaluate an effective policy against a tool call.
 *
 * `degraded` marks results produced from a degraded policy (stale or
 * missing/invalid bundle, see merge.ts / bundle.ts); it propagates to
 * the caller so the SDK can report the condition.
 */
export function evaluatePolicy(policy: EffectivePolicy, input: EvalInput, flags: EvalFlags = {}): EvalResult {
  const degraded = policy.degraded === true;

  if (flags.killSwitchActive) {
    return { effect: 'DENY', reason: 'KILL_SWITCH', degraded };
  }
  if (flags.breakerState === 'FROZEN') {
    return { effect: 'DENY', reason: 'CIRCUIT_BREAKER', degraded };
  }

  const rules = policy.rules;

  // DENY always beats everything below it.
  const denyRule = firstMatchingRule(rules, (r) => r.effect === 'DENY' && ruleMatches(r.match, input));
  if (denyRule) {
    return {
      effect: 'DENY',
      reason: 'DENY_RULE',
      ruleId: denyRule.id,
      degraded,
      ...(denyRule.addTaints ? { addedTaints: denyRule.addTaints } : {})
    };
  }

  const approvalRule = firstMatchingRule(
    rules,
    (r) => r.effect === 'REQUIRE_APPROVAL' && ruleMatches(r.match, input)
  );

  if (approvalRule) {
    const risk = ruleRisk(approvalRule);
    const ttl = clampTtl(approvalRule.ttlSeconds ?? policy.defaults.ttlSeconds);
    const approvers = approvalRule.approversRequired ?? 1;

    if (risk !== 'CRITICAL') {
      const autoRule: AutoRule | undefined = (policy.autoRules ?? []).find(
        (a) => autoRuleActive(a, input.nowMs) && ruleMatchesAutoRule(a, input)
      );
      if (autoRule && RISK_ORDER[risk] <= RISK_ORDER[autoRule.maxRiskLevel ?? 'LOW']) {
        return {
          effect: 'ALLOW',
          reason: 'AUTO_RULE',
          autoRuleId: autoRule.id,
          ruleId: approvalRule.id,
          riskLevel: risk,
          approversRequired: approvers,
          ttlSeconds: ttl,
          degraded
        };
      }
    }

    return {
      effect: 'REQUIRE_APPROVAL',
      reason: 'APPROVAL_RULE',
      ruleId: approvalRule.id,
      riskLevel: risk,
      approversRequired: approvers,
      ttlSeconds: ttl,
      degraded,
      ...(approvalRule.addTaints ? { addedTaints: approvalRule.addTaints } : {}),
      ...(approvalRule.routingGroup ? { routingGroup: approvalRule.routingGroup } : {})
    };
  }

  const observeRule = firstMatchingRule(rules, (r) => r.effect === 'OBSERVE' && ruleMatches(r.match, input));
  if (observeRule) {
    return {
      effect: 'OBSERVE',
      reason: 'OBSERVE_RULE',
      ruleId: observeRule.id,
      degraded,
      ...(observeRule.addTaints ? { addedTaints: observeRule.addTaints } : {})
    };
  }

  const allowRule = firstMatchingRule(rules, (r) => r.effect === 'ALLOW' && ruleMatches(r.match, input, { strictAllow: true }));
  if (allowRule) {
    return {
      effect: 'ALLOW',
      reason: 'ALLOW_RULE',
      ruleId: allowRule.id,
      degraded,
      ...(allowRule.addTaints ? { addedTaints: allowRule.addTaints } : {})
    };
  }

  const unmatched = policy.defaults.unmatched;
  if (unmatched === 'ALLOW') {
    return { effect: 'ALLOW', reason: 'DEFAULT', degraded };
  }
  if (unmatched === 'OBSERVE') {
    return { effect: 'OBSERVE', reason: 'DEFAULT', degraded };
  }
  // Strict default: REQUIRE_APPROVAL. Unmatched strict calls are HIGH risk
  // (conservative default; a matched rule always carries its own risk).
  return {
    effect: 'REQUIRE_APPROVAL',
    reason: 'DEFAULT',
    riskLevel: 'HIGH',
    approversRequired: 1,
    ttlSeconds: clampTtl(policy.defaults.ttlSeconds),
    degraded
  };
}
