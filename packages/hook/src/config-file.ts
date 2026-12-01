import { readFileSync } from 'node:fs';
import type { AithorizedEnv } from './config.js';

/**
 * The agent configuration a system install writes to a root-owned file (`aithorized install --system`), passed to
 * the hook as `--config <path>`.
 *
 * Trust: the agent can change the environment Claude Code starts with (shell dotfiles, an `env` block in settings).
 * If the pinned policy key or the API URL came from there, an agent could point the hook at its own server with its
 * own key and sign itself an allow-all policy. So when `--config` is given, everything that decides trust comes only
 * from the file; the matching `AITHORIZED_*` variables are ignored, not merely overridden (docs/05 T-37).
 */
export interface AgentConfigFile {
  agentKey: string;
  agentId: string;
  tenantId: string;
  policyKey: string;
  baseUrl?: string;
  environment?: string;
  toolsJson?: string;
}

export function parseAgentConfigFile(text: string, source = 'config file'): AgentConfigFile {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(`${source} is not valid JSON`);
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error(`${source} must be a JSON object`);
  const c = parsed as Record<string, unknown>;
  const required = ['agentKey', 'agentId', 'tenantId', 'policyKey'] as const;
  for (const key of required) {
    if (typeof c[key] !== 'string' || (c[key] as string).length === 0) throw new Error(`${source} needs ${key}`);
  }
  const out: AgentConfigFile = {
    agentKey: c.agentKey as string,
    agentId: c.agentId as string,
    tenantId: c.tenantId as string,
    policyKey: c.policyKey as string
  };
  for (const key of ['baseUrl', 'environment', 'toolsJson'] as const) {
    if (c[key] !== undefined) {
      if (typeof c[key] !== 'string') throw new Error(`${source}: ${key} must be a string`);
      out[key] = c[key] as string;
    }
  }
  return out;
}

export function readAgentConfigFile(path: string): AgentConfigFile {
  return parseAgentConfigFile(readFileSync(path, 'utf8'), path);
}

/**
 * The agent environment the hook runs with. With a config file, trust-deciding values come only from it; only the
 * session id (which merely groups requests) may still come from the environment.
 */
export function agentEnvFrom(file: AgentConfigFile | undefined, env: NodeJS.ProcessEnv): { agent: AithorizedEnv; toolsJson: string | undefined } {
  if (file) {
    const agent: AithorizedEnv = { agentKey: file.agentKey, agentId: file.agentId, tenantId: file.tenantId, policyKey: file.policyKey };
    if (file.baseUrl) agent.baseUrl = file.baseUrl;
    if (file.environment) agent.environment = file.environment;
    if (env.AITHORIZED_SESSION_ID) agent.sessionId = env.AITHORIZED_SESSION_ID;
    return { agent, toolsJson: file.toolsJson };
  }
  const agent: AithorizedEnv = {};
  for (const [key, value] of [
    ['agentKey', env.AITHORIZED_AGENT_KEY],
    ['agentId', env.AITHORIZED_AGENT_ID],
    ['tenantId', env.AITHORIZED_TENANT_ID],
    ['baseUrl', env.AITHORIZED_BASE_URL],
    ['sessionId', env.AITHORIZED_SESSION_ID],
    ['environment', env.AITHORIZED_ENVIRONMENT],
    ['policyKey', env.AITHORIZED_POLICY_KEY]
  ] as const) {
    if (value) agent[key] = value;
  }
  return { agent, toolsJson: env.AITHORIZED_TOOLS_JSON };
}
