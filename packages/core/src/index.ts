/**
 * @aithorized/core — deterministic crypto core and policy engine.
 *
 * Every other aithorized component (TS SDK, MCP proxy, hooks, backend)
 * depends on this package. All failure paths are fail-closed: an error
 * means the protected action must NOT execute.
 */

export { jcs } from './crypto/jcs.js';
export {
  sha256,
  base64urlEncode,
  base64urlDecode,
  payloadHash,
  feedbackHash,
  contentSha256,
  checkPayloadHash
} from './crypto/hash.js';
export {
  jwkThumbprint,
  publicJwkToKeyObject,
  privateJwkToKeyObject,
  ed25519PublicKeyToKeyObject,
  ed25519PrivateKeyToKeyObject,
  keyObjectToJwk
} from './crypto/jwk.js';
export type { EcP256Jwk, Ed25519Jwk, JwkThumbprintJwk } from './crypto/jwk.js';
export {
  DECISION_DOMAIN,
  ACTION_DOMAIN,
  HTTP_DOMAIN,
  WS_DOMAIN,
  ENROLL_DOMAIN,
  decisionSigningInput,
  actionSigningInput,
  enrollSigningInput,
  wsSigningInput,
  refreshSigningInput,
  httpSigningInput,
  parseEcdsaDer,
  encodeEcdsaDer,
  normalizeEcdsaLowS,
  signEcdsaP256,
  verifyEcdsaP256,
  signEd25519,
  verifyEd25519
} from './crypto/sign.js';

export {
  RISK_ORDER,
  MIN_TTL_SECONDS,
  MAX_TTL_SECONDS,
  clampTtl,
  evaluatePolicy
} from './policy/evaluate.js';
export { explainEvaluation, simulatePolicy } from './policy/explain.js';
export type {
  RuleEvaluationTrace,
  ExplainResult,
  SimulationSample,
  SimulationTransitionSample,
  SimulationTransition,
  SimulationSummary
} from './policy/explain.js';
export { POLICY_PACKS, getPolicyPack, applyPolicyPack } from './policy/packs.js';
export type { PolicyPackId, PolicyPack } from './policy/packs.js';
export { toolMatches, argMatches, ruleMatches, commandMatches, resolveArgPath, compilePolicyRegex } from './policy/match.js';
export { analyzeCommand, splitShellSegments, tokenizeSegment } from './policy/command-analyzer.js';
export type {
  CommandAnalysis,
  CommandIntent,
  CommandPatternSuggestion,
  DetectedFile,
  DetectedPath,
  DetectedTool
} from './policy/command-analyzer.js';
export { mergePolicies, strictnessOf } from './policy/merge.js';
export { activePause, assertPauseLimits, MAX_PAUSE_MS, PAUSE_MODES } from './policy/pause.js';
export type { MergeOptions } from './policy/merge.js';
export {
  STALE_AFTER_MS,
  verifyBundle,
  pinnedKeyFor,
  bundleStateFromVerification,
  assertOk,
  bundleSigningContent
} from './policy/bundle.js';
export type { BundleStatus, BundleVerification, PinnedPolicyKey, PinnedPolicyKeys } from './policy/bundle.js';
export { loadPolicyYaml, parsePolicyJson, validateRules } from './policy/load.js';
export type {
  RiskLevel,
  Effect,
  UnmatchedDefault,
  ArgPredicate,
  CommandMatch,
  RuleMatch,
  PolicyRule,
  PolicyDefaults,
  PolicyDocument,
  AutoRule,
  Pause,
  PauseMode,
  PolicyBundle,
  EffectivePolicy,
  EvalInput,
  EvalFlags,
  EvalReason,
  EvalResult
} from './policy/types.js';

export {
  CLOCK_SKEW_ALLOWANCE_MS,
  MAX_CREATE_ATTEMPTS,
  createLocalDeadline,
  shouldRetryCreate,
  awaitResolutionBeforeDeadline
} from './lifecycle/deadline.js';
export type { LocalDeadline } from './lifecycle/deadline.js';
export {
  verifyDecisionBundle,
  keyClassCanDecide,
  KEY_CLASSES,
  DIRECTORY_DOMAIN,
  directorySigningInput,
  verifyDirectory
} from './lifecycle/verify.js';
export type {
  RequestStatus,
  KeyClass,
  DeviceDirectoryKey,
  DeviceKeyDirectory,
  DecisionObject,
  DecisionSignature,
  DecisionBundle,
  EditableField,
  VerifyDecisionOptions,
  VerificationResult
} from './lifecycle/verify.js';
export { redactForPreview, REDACTED_VALUE, DEFAULT_KEY_GLOBS } from './lifecycle/redact.js';
export type { RedactionConfig, PreviewField, RedactionResult } from './lifecycle/redact.js';
export { createUnifiedDiffPreview, runPreviewProviders } from './lifecycle/preview.js';
export type { VerifiedPreview, PreviewProvider } from './lifecycle/preview.js';
export { computeBatchHash, verifyBatchInclusion } from './lifecycle/batch.js';
export type { BatchDecision } from './lifecycle/batch.js';

export {
  CoreError,
  JcsError,
  CryptoError,
  PolicyError,
  VerificationError
} from './errors.js';
export type { VerificationCode } from './errors.js';
