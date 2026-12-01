import { parsePolicyKey } from '../config.js';
import { parseAgentConfigFile, type AgentConfigFile } from '../config-file.js';

/**
 * Parse the agent environment block the dashboard shows (Agents → Connect an agent): `KEY=value` lines, values
 * optionally in single or double quotes, `#` comments and blank lines ignored.
 */
export function parseEnvFile(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) throw new Error(`not KEY=value: ${line.slice(0, 40)}`);
    const key = line.slice(0, eq).replace(/^export\s+/, '').trim();
    let value = line.slice(eq + 1).trim();
    if (value.length >= 2 && (value[0] === "'" || value[0] === '"') && value[value.length - 1] === value[0]) value = value.slice(1, -1);
    out[key] = value;
  }
  return out;
}

/** The root-owned config file content, from the dashboard's environment block. Validates the pinned policy key. */
export function agentConfigFromEnvFile(text: string): AgentConfigFile {
  const env = parseEnvFile(text);
  const draft: Record<string, string> = {};
  const map: [keyof AgentConfigFile, string][] = [
    ['agentKey', 'AITHORIZED_AGENT_KEY'],
    ['agentId', 'AITHORIZED_AGENT_ID'],
    ['tenantId', 'AITHORIZED_TENANT_ID'],
    ['policyKey', 'AITHORIZED_POLICY_KEY'],
    ['baseUrl', 'AITHORIZED_BASE_URL'],
    ['environment', 'AITHORIZED_ENVIRONMENT'],
    ['toolsJson', 'AITHORIZED_TOOLS_JSON']
  ];
  for (const [field, name] of map) if (env[name]) draft[field] = env[name];
  const config = parseAgentConfigFile(JSON.stringify(draft), 'the environment file (AITHORIZED_*)');
  parsePolicyKey(config.policyKey); // throws on a malformed pin
  return config;
}
