/**
 * `@aithorized/core/policy`: the policy loader and evaluator without the crypto modules, so it runs in a browser
 * (the docs site's policy builder). Same code as the main entry; nothing here touches `node:crypto`.
 */
export { loadPolicyYaml, parsePolicyJson, validateRules } from './load.js';
export { evaluatePolicy, clampTtl, MIN_TTL_SECONDS, MAX_TTL_SECONDS, RISK_ORDER } from './evaluate.js';
export { explainEvaluation, simulatePolicy } from './explain.js';
export type {
  RuleEvaluationTrace,
  ExplainResult,
  SimulationSample,
  SimulationTransitionSample,
  SimulationTransition,
  SimulationSummary
} from './explain.js';
export { POLICY_PACKS, getPolicyPack, applyPolicyPack } from './packs.js';
export type { PolicyPackId, PolicyPack } from './packs.js';
export { toolMatches, argMatches, ruleMatches, commandMatches, resolveArgPath, compilePolicyRegex } from './match.js';
export { analyzeCommand, splitShellSegments, tokenizeSegment } from './command-analyzer.js';
export { activePause, MAX_PAUSE_MS, PAUSE_MODES } from './pause.js';
export { PolicyError } from '../errors.js';
export type {
  CommandAnalysis,
  CommandIntent,
  CommandPatternSuggestion,
  DetectedFile,
  DetectedPath,
  DetectedTool
} from './command-analyzer.js';
export type {
  ArgPredicate,
  AutoRule,
  CommandMatch,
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
