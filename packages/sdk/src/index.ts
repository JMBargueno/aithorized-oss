/**
 * @aithorized/sdk — TypeScript SDK for aithorized.
 *
 * Wraps `@aithorized/core` to provide the `withApproval`/`guard`
 * lifecycle (docs/02 section 3.2): local policy evaluation, the
 * fail-closed request lifecycle, decision-bundle verification, and
 * Shadow-Mode observations.
 */

export { Aithorized } from './client.js';
export type { GuardCallOptions, WithApprovalConfig } from './client.js';

export {
  AithorizedError,
  AithorizedRejectedError,
  AithorizedExpiredError,
  AithorizedCircuitBrokenError,
  AithorizedKillSwitchError,
  AithorizedSuspendedError,
  AithorizedDeniedError,
  AithorizedVerificationError,
  AithorizedWaitTooLongError,
  AithorizedHttpError,
  isRetryableCreateError,
  type PermissionHint
} from './errors.js';

export { HttpTransport, parseSse, type AithorizedTransport, type HttpTransportConfig } from './transport.js';

export { PolicySource, POLICY_REFRESH_MS } from './policy-source.js';

export { ObservationQueue, MAX_OBSERVATIONS_PER_BATCH } from './observations.js';

export { aithorizedConfigFromEnv, denyReasonFor, parsePolicyKey, parseToolsJson } from './env.js';
export type { AithorizedEnv, Guard } from './env.js';

export { agentEnvFrom, parseAgentConfigFile, readAgentConfigFile } from './config-file.js';
export type { AgentConfigFile } from './config-file.js';

export type {
  AithorizedConfig,
  CreateRequestBody,
  CreateResult,
  AgentEvent,
  DryRunPreview,
  PinnedPolicyKey,
  RedactionConfig,
  ExecutionReport,
  Observation,
  ObservationsBatch,
  GuardDecision,
  GuardOutcome
} from './types.js';

// Re-export the core primitives the SDK is built on, so integrators have a
// single import surface.
export {
  payloadHash,
  jcs,
  redactForPreview,
  evaluatePolicy,
  mergePolicies,
  verifyDecisionBundle,
  verifyBundle,
  createLocalDeadline,
  awaitResolutionBeforeDeadline,
  shouldRetryCreate
} from '@aithorized/core';
export type {
  RiskLevel,
  Effect,
  PolicyRule,
  PolicyDocument,
  PolicyBundle,
  EffectivePolicy,
  EvalResult,
  EditableField,
  DecisionBundle,
  DecisionObject
} from '@aithorized/core';
