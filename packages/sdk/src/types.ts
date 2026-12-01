import { ed25519PublicKeyToKeyObject } from '@aithorized/core';
import type {
  DecisionBundle,
  EditableField,
  PolicyDocument,
  PreviewField,
  RiskLevel,
  VerificationCode
} from '@aithorized/core';
import type { AithorizedTransport } from './transport.js';

/** A trusted dry-run preview produced by an adapter (docs/03 section 2.1). */
export interface DryRunPreview {
  source: string;
  kind: string;
  summary: string;
  impact?: Record<string, unknown>;
}

/** Pinned server policy key (Ed25519 JWK) used to verify the bundle. */
export interface PinnedPolicyKey {
  keyId: string;
  publicKeyJwk: { kty: 'OKP'; crv: 'Ed25519'; x: string };
}

/** Core's form of the pinned keys (KeyObjects), one or an accept-list. */
export function toCorePinnedKeys(pinned: PinnedPolicyKey | readonly PinnedPolicyKey[]): { keyId: string; publicKey: ReturnType<typeof ed25519PublicKeyToKeyObject> }[] {
  const keys: readonly PinnedPolicyKey[] = Array.isArray(pinned) ? pinned : [pinned as PinnedPolicyKey];
  return keys.map((k) => ({ keyId: k.keyId, publicKey: ed25519PublicKeyToKeyObject(k.publicKeyJwk) }));
}

export interface RedactionConfig {
  keyGlobs?: string[];
  paths?: string[];
  valueRegexes?: string[];
  maxValueLength?: number;
}

export interface AithorizedConfig {
  /** Agent API key, `ak_live_…` or `ak_test_…`. */
  agentKey: string;
  /** Verified agent identifier (set by the integration, not the LLM). */
  agentId: string;
  /** Tenant identifier the agent belongs to. */
  tenantId: string;
  /** Base URL, e.g. `https://api.aithorized.dev/v1`. Defaults to the public cloud. */
  baseUrl?: string;
  /**
   * Pinned server key(s): the policy bundle and the device key directory must be signed by one of them (C-06, C-07).
   * Pin a list during a key rotation (the outgoing and the incoming key), then drop the old one. Without it the bundle
   * is treated as missing (fail-closed).
   */
  pinnedPolicyKey?: PinnedPolicyKey | readonly PinnedPolicyKey[];
  /** Local policy document merged (stricter) with the signed bundle. */
  localPolicy?: PolicyDocument | null;
  redaction?: RedactionConfig;
  /** Clock skew allowance in ms. Defaults to core's 5000. */
  clockSkewAllowanceMs?: number;
  /**
   * The longest this integration can wait for a human, in ms (docs/05 T-33): a hook the host kills at its timeout
   * must decide before that. A call whose policy wait (ttlSeconds) exceeds it is denied before any request is
   * created, and the local wait never runs past it. Unset: wait as long as the policy says.
   */
  maxWaitMs?: number;
  /** Injectable clock (tests). Defaults to Date.now. */
  now?: () => number;
  /** Injectable fetch (tests). Defaults to globalThis.fetch. */
  fetchImpl?: typeof globalThis.fetch;
  /** Injectable transport (tests / custom backends). Overrides fetchImpl. */
  transport?: AithorizedTransport;
  /** Default session id for requests (per-call value wins). */
  sessionId?: string;
  /** Default environment tag for context. */
  environment?: string;
  /** W3C trace context header value. */
  traceparent?: string;
  /**
   * Subscribe to the server's tenant-scoped SSE policy invalidation stream (`GET /v1/policies/events`)
   * so policy updates, pauses, and auto-rules take effect immediately without waiting for `policyRefreshMs`.
   * Enable in long-running processes (e.g. MCP proxy, daemons); leave false in one-shot CLI hooks.
   */
  livePolicyUpdates?: boolean;
  /** How often (ms) the signed policy bundle is refreshed when no invalidation push arrived. Defaults to 60_000. */
  policyRefreshMs?: number;
}

/** The request body POSTed to /v1/requests (docs/03 section 2.1). */
export interface CreateRequestBody {
  agentId: string;
  sessionId?: string;
  action: string;
  payload: unknown;
  payloadHash: string;
  payloadPreview: { redactedPaths: string[]; fields: PreviewField[] };
  dryRunPreview: DryRunPreview | null;
  diffPreview: unknown;
  editableFields: EditableField[];
  reason?: string;
  riskLevel: RiskLevel;
  approversRequired: number;
  ttlSeconds: number;
  policy: { ruleId?: string; version?: number };
  context?: Record<string, unknown>;
}

/** 201 response from POST /v1/requests (docs/03 section 2.1). */
export interface CreateResult {
  id: string;
  status: 'PENDING' | 'APPROVED';
  riskLevel: RiskLevel;
  approversRequired: number;
  payloadHash: string;
  createdAt: string;
  expiresAt: string;
  streamUrl?: string;
}

/** A parsed SSE event on GET /v1/requests/{id}/events. */
export interface AgentEvent {
  /** Event name: pending | delivered | auditor | signature_added | resolved | killed | policy_updated. */
  event: string;
  /** SSE `id:` field, for Last-Event-ID resume. */
  id?: string;
  /** Parsed `data:` payload (JSON, or raw string when it is not JSON). */
  data: unknown;
}

/** POST /v1/requests/{id}/execution body (docs/03 section 2.4). */
export interface ExecutionReport {
  executed: boolean;
  finalPayloadHash: string;
  outcome: 'SUCCESS' | 'FAILURE';
  durationMs: number;
  errorCode?: string;
}

/** POST /v1/observations body (docs/03 section 2.5). */
export interface Observation {
  ts: string;
  tool: string;
  argsShape: Record<string, string>;
  sample?: Record<string, unknown>;
  environment?: string;
  outcome?: string;
  wouldMatchRuleId?: string;
}

export interface ObservationsBatch {
  agentId: string;
  observations: Observation[];
}

/** `PAUSED`: a human-signed pause in the verified bundle covers this agent, so the call is not gated (docs/05 T-30). */
export type GuardDecision = 'ALLOW' | 'OBSERVE' | 'APPROVED' | 'MODIFIED_APPROVED' | 'PAUSED';

/** Result of a guard() call for a call that may proceed. */
export interface GuardOutcome {
  decision: GuardDecision;
  /** The exact arguments to execute: finalPayload after approval, original otherwise. */
  finalArgs: unknown;
  /** Present when the call went through the approval lifecycle. */
  requestId?: string;
  policyVersion?: number;
  /** True when a degraded (stale/missing/invalid) policy was in force. */
  degraded?: boolean;
  /** Changed editable paths, present for MODIFIED_APPROVED. */
  modifiedPaths?: string[];
  /** For PAUSED: when the pause ends (RFC 3339). */
  pausedUntil?: string;
}

export { type DecisionBundle, type VerificationCode, type RiskLevel, type EditableField };
