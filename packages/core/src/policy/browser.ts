/**
 * `@aithorized/core/policy`: the policy loader and evaluator without the crypto modules, so it runs in a browser
 * (the docs site's policy builder). Same code as the main entry; nothing here touches `node:crypto`.
 */
export { loadPolicyYaml, parsePolicyJson, validateRules } from './load.js';
export { evaluatePolicy, clampTtl, MIN_TTL_SECONDS, MAX_TTL_SECONDS, RISK_ORDER } from './evaluate.js';
export { toolMatches, argMatches, ruleMatches } from './match.js';
export { activePause, MAX_PAUSE_MS, PAUSE_MODES } from './pause.js';
export { PolicyError } from '../errors.js';
export type {
  ArgPredicate,
  AutoRule,
  Effect,
  EffectivePolicy,
  EvalFlags,
  EvalInput,
  EvalReason,
  EvalResult,
  Pause,
  PauseMode,
  PolicyDefaults,
  PolicyDocument,
  PolicyRule,
  RiskLevel,
  RuleMatch,
  UnmatchedDefault
} from './types.js';
