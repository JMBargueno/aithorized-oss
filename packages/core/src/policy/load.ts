import { parse } from 'yaml';
import { z } from 'zod';
import { PolicyError } from '../errors.js';
import { compilePolicyRegex } from './match.js';
import type { PolicyDocument, PolicyRule } from './types.js';

/**
 * Policy document loading and validation.
 *
 * Accepts the YAML format from docs/02 section 3.4 (aithorized.policy.yaml)
 * or the JSON equivalent. Validation is fail-closed: any invalid
 * configuration throws PolicyError.
 */

const RISK_LEVELS = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;
const EFFECTS = ['ALLOW', 'OBSERVE', 'REQUIRE_APPROVAL', 'DENY'] as const;

const argPredicateSchema = z
  .object({
    eq: z.unknown().optional(),
    gt: z.number().optional(),
    gte: z.number().optional(),
    lt: z.number().optional(),
    lte: z.number().optional(),
    regex: z.string().optional(),
    glob: z.string().optional(),
    notGlob: z.string().optional()
  })
  .strict();

const ruleSchema = z
  .object({
    id: z.string().min(1),
    name: z.string().trim().min(1).max(120).optional(),
    match: z
      .object({
        tool: z.string().min(1),
        args: z.record(z.string(), argPredicateSchema).optional()
      })
      .strict(),
    effect: z.enum(EFFECTS),
    riskLevel: z.enum(RISK_LEVELS).optional(),
    approversRequired: z.number().int().min(1).max(10).optional(),
    ttlSeconds: z.number().int().min(1).max(86400).optional()
  })
  .strict();

const autoRuleSchema = z
  .object({
    id: z.string().min(1),
    match: z
      .object({
        tool: z.string().min(1),
        args: z.record(z.string(), argPredicateSchema).optional()
      })
      .strict(),
    agentIds: z.array(z.string()).optional(),
    maxRiskLevel: z.enum(RISK_LEVELS).optional(),
    expiresAt: z.string(),
    maxUses: z.number().int().min(1).max(1000).optional(),
    uses: z.number().int().min(0).optional()
  })
  .strict();

const policyDocumentSchema = z
  .object({
    version: z.number().int().optional(),
    defaults: z
      .object({
        unmatched: z.enum(['ALLOW', 'OBSERVE', 'REQUIRE_APPROVAL']),
        ttlSeconds: z.number().int().min(1)
      })
      .strict(),
    rules: z.array(ruleSchema),
    autoRules: z.array(autoRuleSchema).optional()
  })
  .strict();

function semanticChecks(parsed: z.infer<typeof policyDocumentSchema>, source: string): void {
  const seen = new Set<string>();
  for (const rule of parsed.rules) {
    if (seen.has(rule.id)) {
      throw new PolicyError('POLICY_INVALID', `duplicate rule id in ${source}: ${rule.id}`);
    }
    seen.add(rule.id);
    if (rule.effect === 'REQUIRE_APPROVAL' && rule.riskLevel === undefined) {
      throw new PolicyError('POLICY_INVALID', `rule ${rule.id} in ${source}: REQUIRE_APPROVAL requires riskLevel`);
    }
    const args = rule.match.args ?? {};
    for (const [name, predicate] of Object.entries(args)) {
      if (typeof predicate.regex === 'string') {
        try {
          compilePolicyRegex(predicate.regex);
        } catch {
          throw new PolicyError('POLICY_INVALID', `rule ${rule.id} in ${source}: invalid regex for arg '${name}'`);
        }
      }
    }
  }

  const seenAuto = new Set<string>();
  for (const autoRule of parsed.autoRules ?? []) {
    if (seenAuto.has(autoRule.id)) {
      throw new PolicyError('POLICY_INVALID', `duplicate auto-rule id in ${source}: ${autoRule.id}`);
    }
    seenAuto.add(autoRule.id);
    if (autoRule.maxRiskLevel === 'CRITICAL') {
      throw new PolicyError('POLICY_INVALID', `auto-rule ${autoRule.id} in ${source}: maxRiskLevel can never be CRITICAL`);
    }
    if (Number.isNaN(Date.parse(autoRule.expiresAt))) {
      throw new PolicyError('POLICY_INVALID', `auto-rule ${autoRule.id} in ${source}: invalid expiresAt`);
    }
  }
}

/** Parse and validate a policy document from a YAML string. */
export function loadPolicyYaml(text: string): PolicyDocument {
  let raw: unknown;
  try {
    raw = parse(text);
  } catch (err) {
    throw new PolicyError('POLICY_INVALID', `YAML parse error: ${(err as Error).message}`);
  }
  const result = policyDocumentSchema.safeParse(raw);
  if (!result.success) {
    const first = result.error.issues[0];
    const path = first?.path.join('.') ?? '?';
    throw new PolicyError('POLICY_INVALID', `invalid policy document at '${path}': ${result.error.message}`);
  }
  semanticChecks(result.data, 'yaml');
  return result.data as unknown as PolicyDocument;
}

/** Parse and validate a policy document from a JSON value (e.g. a signed bundle body). */
export function parsePolicyJson(value: unknown, source = 'json'): PolicyDocument {
  const result = policyDocumentSchema.safeParse(value);
  if (!result.success) {
    const first = result.error.issues[0];
    const path = first?.path.join('.') ?? '?';
    throw new PolicyError('POLICY_INVALID', `invalid policy document at '${path}': ${result.error.message}`);
  }
  semanticChecks(result.data, source);
  return result.data as unknown as PolicyDocument;
}

/** Convenience: validate individual rules (used by the backend on policy edit). */
export function validateRules(rules: PolicyRule[], source = 'rules'): void {
  for (const rule of rules) {
    const parsed = ruleSchema.safeParse(rule);
    if (!parsed.success) {
      throw new PolicyError('POLICY_INVALID', `invalid rule ${rule.id} in ${source}: ${parsed.error.message}`);
    }
    if (rule.effect === 'REQUIRE_APPROVAL' && rule.riskLevel === undefined) {
      throw new PolicyError('POLICY_INVALID', `rule ${rule.id} in ${source}: REQUIRE_APPROVAL requires riskLevel`);
    }
  }
}
