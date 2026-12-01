import type { GuardCallOptions } from './client.js';
import {
  AithorizedCircuitBrokenError,
  AithorizedDeniedError,
  AithorizedExpiredError,
  AithorizedKillSwitchError,
  AithorizedRejectedError,
  AithorizedVerificationError,
  AithorizedWaitTooLongError
} from './errors.js';
import type { AithorizedConfig, GuardOutcome, PinnedPolicyKey } from './types.js';

/**
 * The guard seam. `Aithorized` satisfies it; tests and integrations inject a fake or real client.
 * Every tool call is evaluated here — the LLM never decides whether a call is protected.
 */
export interface Guard {
  guard(action: string, args: unknown, options?: GuardCallOptions): Promise<GuardOutcome>;
}

/** Aithorized agent identity, from env (docs/02 section 3.1/3.3). */
export interface AithorizedEnv {
  agentKey?: string;
  agentId?: string;
  tenantId?: string;
  baseUrl?: string;
  sessionId?: string;
  environment?: string;
  /** AITHORIZED_POLICY_KEY: the pinned policy key(s), JSON, as the dashboard's Connect an agent card shows them. */
  policyKey?: string;
}

/**
 * Parse `AITHORIZED_POLICY_KEY`: one `{ keyId, publicKeyJwk }` or a list of them (during a key rotation).
 * Without a pin the SDK treats the policy bundle as missing and every call needs CRITICAL approval (fail-closed).
 */
export function parsePolicyKey(raw: string): PinnedPolicyKey | PinnedPolicyKey[] {
  const parsed = JSON.parse(raw) as unknown;
  const keys = Array.isArray(parsed) ? parsed : [parsed];
  for (const k of keys as { keyId?: unknown; publicKeyJwk?: { kty?: unknown; crv?: unknown; x?: unknown } }[]) {
    if (typeof k?.keyId !== 'string' || k.publicKeyJwk?.kty !== 'OKP' || k.publicKeyJwk.crv !== 'Ed25519' || typeof k.publicKeyJwk.x !== 'string') {
      throw new Error('AITHORIZED_POLICY_KEY must be {"keyId", "publicKeyJwk": {"kty":"OKP","crv":"Ed25519","x"}} or a list of them');
    }
  }
  return parsed as PinnedPolicyKey | PinnedPolicyKey[];
}

/** Build an `AithorizedConfig` from an `AithorizedEnv` map, failing if required keys are missing. */
export function aithorizedConfigFromEnv(env: AithorizedEnv): AithorizedConfig {
  if (!env.agentKey) throw new Error('AITHORIZED_AGENT_KEY is required');
  if (!env.agentId) throw new Error('AITHORIZED_AGENT_ID is required');
  const config: AithorizedConfig = {
    agentKey: env.agentKey,
    agentId: env.agentId,
    tenantId: env.tenantId ?? ''
  };
  if (env.baseUrl) config.baseUrl = env.baseUrl;
  if (env.sessionId) config.sessionId = env.sessionId;
  if (env.environment) config.environment = env.environment;
  if (env.policyKey) config.pinnedPolicyKey = parsePolicyKey(env.policyKey);
  return config;
}

/** Parse per-tool guard overrides from a JSON string (`AITHORIZED_TOOLS_JSON`). */
export function parseToolsJson<T = Record<string, unknown>>(raw: string | undefined): Record<string, T> | undefined {
  if (!raw) return undefined;
  const parsed = JSON.parse(raw) as Record<string, T>;
  if (parsed === null || typeof parsed !== 'object') throw new Error('AITHORIZED_TOOLS_JSON must be an object');
  return parsed;
}

/** The fixed, human- and model-readable deny reasons for fail-closed SDK errors (docs/03 section 6). */
export function denyReasonFor(err: unknown, opts?: { waitTooLongHint?: string }): string {
  if (err instanceof AithorizedRejectedError) {
    return `[aithorized] Rejected by human reviewer. Feedback: ${err.feedback}. Do not retry the same action unchanged.`;
  }
  if (err instanceof AithorizedExpiredError) {
    return err.message;
  }
  if (err instanceof AithorizedCircuitBrokenError) {
    return 'This agent has been frozen by the aithorized circuit breaker. Stop and wait for a human.';
  }
  if (err instanceof AithorizedKillSwitchError) {
    return 'The kill switch is active. All protected actions are blocked. Stop and wait for a human.';
  }
  if (err instanceof AithorizedDeniedError) {
    return err.message;
  }
  if (err instanceof AithorizedVerificationError) {
    return `[aithorized] The approval decision for \`${err.action}\` failed verification (${err.check}). The action was not executed.`;
  }
  if (err instanceof AithorizedWaitTooLongError) {
    return opts?.waitTooLongHint ? `${err.message}${opts.waitTooLongHint}` : err.message;
  }
  return `[aithorized] The action could not be approved (${err instanceof Error ? err.message : String(err)}). It was not executed.`;
}
