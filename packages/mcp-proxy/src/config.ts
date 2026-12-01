import type { AithorizedConfig, PinnedPolicyKey } from '@aithorized/sdk';
import type { ToolGuardOptions } from './interceptor.js';

/** How to reach the downstream MCP server (docs/02 section 3.1). */
export interface UpstreamSpec {
  /** Command string, e.g. "npx -y @modelcontextprotocol/server-postgres $DATABASE_URL". */
  command: string;
  /** Run through the shell. Defaults to true. */
  shell?: boolean;
  /** Environment handed to the upstream (holds downstream credentials). */
  env?: NodeJS.ProcessEnv;
  cwd?: string;
}

export interface McpProxyConfig {
  upstream: UpstreamSpec;
  aithorized: AithorizedConfig;
  /** Per-tool guard overrides keyed by tool name. */
  tools?: Record<string, ToolGuardOptions>;
}

/** Aithorized agent identity, from env (docs/02 section 3.1 config example). */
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
 * Parse AITHORIZED_POLICY_KEY: one `{ keyId, publicKeyJwk }` or a list of them (during a key rotation). Without a pin
 * the SDK treats the policy bundle as missing and every call needs CRITICAL approval (fail-closed).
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

/** Parse per-tool guard overrides from a JSON string. */
export function parseToolsJson(raw: string | undefined): Record<string, ToolGuardOptions> | undefined {
  if (!raw) return undefined;
  const parsed = JSON.parse(raw) as Record<string, ToolGuardOptions>;
  if (parsed === null || typeof parsed !== 'object') throw new Error('AITHORIZED_TOOLS_JSON must be an object');
  return parsed;
}
