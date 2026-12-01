import { aithorizedConfigFromEnv, parsePolicyKey, parseToolsJson as sdkParseToolsJson, type AithorizedEnv } from '@aithorized/sdk';
import type { AithorizedConfig } from '@aithorized/sdk';
import type { ToolGuardOptions } from './interceptor.js';

export { aithorizedConfigFromEnv, parsePolicyKey, type AithorizedEnv };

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

/** Parse per-tool guard overrides from a JSON string. */
export function parseToolsJson(raw: string | undefined): Record<string, ToolGuardOptions> | undefined {
  return sdkParseToolsJson<ToolGuardOptions>(raw);
}
