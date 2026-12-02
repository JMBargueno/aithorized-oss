/**
 * Policy types (docs/02-architecture.md section 3.4).
 *
 * Policies are evaluated deterministically and locally. The backend
 * re-evaluates the same bundle and can only escalate risk, never lower it.
 */

import type { CommandIntent } from './command-analyzer.js';

export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type Effect = 'ALLOW' | 'OBSERVE' | 'REQUIRE_APPROVAL' | 'DENY';

export type UnmatchedDefault = 'ALLOW' | 'OBSERVE' | 'REQUIRE_APPROVAL';

/** Argument predicate; every defined condition must hold (AND). */
export interface ArgPredicate {
  eq?: unknown;
  gt?: number;
  gte?: number;
  lt?: number;
  lte?: number;
  regex?: string;
  notRegex?: string;
  glob?: string;
  notGlob?: string;
  /** Every substring or glob in the array must match (string values). */
  containsAll?: string[];
  /** Combine multiple predicates on the same argument (AND). */
  allOf?: ArgPredicate[];
}

/** Structured shell command matching derived from `analyzeCommand()`. */
export interface CommandMatch {
  /** Match any detected tool name (glob, e.g. "git", "python*"). */
  tools?: string[];
  /** Match any detected subcommand (glob, e.g. "push", "delete*"). */
  subcommands?: string[];
  /** Match if any detected intent is in this list. */
  intents?: CommandIntent[];
  /** Match if any detected path or file path matches any glob here. */
  paths?: string[];
  /** Exclude if any detected path or file path matches any glob here. */
  excludePaths?: string[];
  /** Match if any detected URL or host matches any glob here. */
  urls?: string[];
  /** Match if any detected flag is present (glob, e.g. "--force", "-rf"). */
  flags?: string[];
  /** Exclude if any detected flag is present (glob). */
  excludeFlags?: string[];
  /** Require (true) or exclude (false) commands touching sensitive paths. */
  sensitive?: boolean;
}

export interface RuleMatch {
  /** Tool-name glob (e.g. "sql.*", "stripe.refund"). */
  tool: string;
  /** Optional agent IDs or globs this rule applies to (empty or absent means all). */
  agentIds?: string[];
  /** Optional environments this rule applies to (e.g. ["prod", "staging"]). */
  environments?: string[];
  /** Predicates keyed by payload argument name (supports dot-notation e.g. "headers.host"). */
  args?: Record<string, ArgPredicate>;
  /** Structured shell command matching using analyzeCommand(). */
  command?: CommandMatch;
  /** Match only when any of these session taints are active. */
  sessionTaints?: string[];
}

export interface PolicyRule {
  id: string;
  /** Human-readable name for the rule (displayed in app & dashboard). */
  name?: string;
  /** Optional longer explanation of what the rule guards and why. */
  description?: string;
  /** Optional categorization tags for filtering in web & mobile. */
  tags?: string[];
  match: RuleMatch;
  effect: Effect;
  /** Required for effect REQUIRE_APPROVAL. */
  riskLevel?: RiskLevel;
  /** Default 1, range [1, 10]. */
  approversRequired?: number;
  /** Default from defaults.ttlSeconds, clamped to [30, 3600]. */
  ttlSeconds?: number;
  /** Session taints attached when this rule matches (e.g. ["touched_secrets"]). */
  addTaints?: string[];
  /** Optional routing group (e.g. "dba", "devops", "leads"). */
  routingGroup?: string;
  /** Optional TTL percentage [10..90] after which escalation triggers. */
  escalationAtPercent?: number;
  /** Allow desktop WebAuthn/Passkey approval for LOW/MEDIUM rules. */
  allowDesktopPasskey?: boolean;
}

export interface PolicyDefaults {
  /** What unmatched calls do: ALLOW, OBSERVE (shadow) or REQUIRE_APPROVAL (strict). */
  unmatched: UnmatchedDefault;
  ttlSeconds: number;
}

export interface PolicyDocument {
  version?: number | undefined;
  defaults: PolicyDefaults;
  rules: PolicyRule[];
  /** Bundle only; local documents may carry auto-rules too. */
  autoRules?: AutoRule[] | undefined;
}

/**
 * Temporary auto-approval rule (docs/03 section 3.4, FR-3.3).
 * Time-boxed (<= 24 h from creation), capped uses, and can never cover
 * CRITICAL risk.
 */
export interface AutoRule {
  id: string;
  match: RuleMatch;
  /** Empty or absent means all agents. */
  agentIds?: string[];
  /** Never CRITICAL. A rule does not cover calls with risk above this. */
  maxRiskLevel?: RiskLevel;
  /** RFC 3339 timestamp; the rule is inactive from this moment on. */
  expiresAt: string;
  maxUses?: number;
  /** Uses consumed so far (supplied by the caller; 0 by default). */
  uses?: number;
  /** Cumulative numeric budget over a payload argument (e.g. refund amount). */
  budget?: {
    field: string;
    maxTotal: number;
    consumed?: number;
  };
}

export type PauseMode = 'PASSTHROUGH' | 'AUTO_APPROVE' | 'AUTO_DENY';

/**
 * A human-signed pause or temporary override of the guardrail (replaces the local kill-switch file of spec 005). Set only by a
 * STRONG-signed `pause.activate` from an OWNER or ADMIN phone, carried in the signed bundle, never in a policy
 * document (so no YAML, dashboard edit or local policy can add one). While active for an agent, `PASSTHROUGH`
 * (the default) lets calls through ungated, `AUTO_APPROVE` approves `REQUIRE_APPROVAL` calls (respecting `DENY` and,
 * unless `includeCritical` is true, `CRITICAL`), and `AUTO_DENY` blocks `REQUIRE_APPROVAL` calls without revoking keys.
 * It ends at `until` (at most 24 h after it was set) or when resumed.
 */
export interface Pause {
  id: string;
  /** RFC 3339: the pause is over from this moment on. */
  until: string;
  /** Empty or absent means every agent of the tenant. */
  agentIds?: string[];
  /** User who signed it. */
  by?: string;
  /** Temporary override mode. Absent means `'PASSTHROUGH'`. */
  mode?: PauseMode;
  /** Only for `mode === 'AUTO_APPROVE'`: whether CRITICAL calls are also auto-approved (default false). */
  includeCritical?: boolean;
}

/** Signed policy bundle as returned by GET /v1/policies/bundle. */
export interface PolicyBundle extends PolicyDocument {
  signature: string; // base64url Ed25519 over JCS(bundle without "signature")
  keyId: string;
  /** Absent when nothing is paused (the field is never sent as null). */
  pause?: Pause | undefined;
}

/**
 * The policy actually in force after merge/degradation
 * (see merge.ts / bundle.ts). `degraded` marks policies produced from a
 * stale, missing or invalid bundle.
 */
export interface EffectivePolicy extends PolicyDocument {
  autoRules: AutoRule[];
  /** Only from a valid (verified, fresh) bundle; a degraded policy never carries one. */
  pause?: Pause | undefined;
  degraded?: boolean | undefined;
  /** Why the policy is degraded (for audit/reporting). */
  degradeReason?: 'STALE' | 'INVALID' | 'MISSING' | undefined;
}

export interface EvalInput {
  /** Verified tool identifier (set by the interception layer, never the LLM). */
  tool: string;
  args?: Record<string, unknown>;
  agentId?: string;
  environment?: string;
  /** Current time in ms epoch. */
  nowMs: number;
  /** Active session taints for sequential rules. */
  activeTaints?: string[];
}

export interface EvalFlags {
  /** Tenant (or scope) Kill Switch is active. */
  killSwitchActive?: boolean;
  /** Circuit breaker state of the agent. */
  breakerState?: 'ACTIVE' | 'FROZEN';
}

export type EvalReason =
  | 'KILL_SWITCH'
  | 'CIRCUIT_BREAKER'
  | 'DENY_RULE'
  | 'AUTO_RULE'
  | 'APPROVAL_RULE'
  | 'OBSERVE_RULE'
  | 'ALLOW_RULE'
  | 'DEFAULT';

export interface EvalResult {
  effect: Effect;
  reason: EvalReason;
  ruleId?: string;
  autoRuleId?: string;
  riskLevel?: RiskLevel;
  approversRequired?: number;
  ttlSeconds?: number;
  /** True when a degraded (stale/missing/invalid) policy was in force. */
  degraded?: boolean;
  /** Taints added by the matched rule. */
  addedTaints?: string[];
  /** Routing group from the matched rule. */
  routingGroup?: string;
}
