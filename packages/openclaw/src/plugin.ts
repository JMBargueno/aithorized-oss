import { readFileSync } from 'node:fs';
import { ignoredLocalPauseNotice } from '@aithorized/core/kill-switch';
import { aithorizedConfigFromEnv, type Guard } from '@aithorized/hook';
import { Aithorized } from '@aithorized/sdk';
import { createBeforeToolCall, type BeforeToolCallEvent, type BeforeToolCallResult } from './guard-hook.js';

/** OpenClaw allows a hook to be awaited for at most 10 minutes (`hooks.timeouts.*`, capped at 600000 ms). */
export const HOST_MAX_TIMEOUT_MS = 600_000;
/** aithorized blocks this long before the host would give up, so the denial is ours and says why. */
export const BUDGET_MARGIN_MS = 10_000;
export const DEFAULT_BUDGET_MS = HOST_MAX_TIMEOUT_MS - BUDGET_MARGIN_MS;

/** The subset of openclaw's `OpenClawPluginApi` this plugin uses (src/plugins/plugin-api.types.ts). */
export interface PluginApi {
  pluginConfig?: Record<string, unknown>;
  on(
    hookName: 'before_tool_call',
    handler: (event: BeforeToolCallEvent) => Promise<BeforeToolCallResult | undefined>,
    opts?: { priority?: number; timeoutMs?: number }
  ): void;
  logger?: { info?: (message: string) => void; warn?: (message: string) => void };
}

/**
 * Plugin config (`plugins.entries.aithorized.config` in openclaw.json). Each field falls back to the matching
 * `AITHORIZED_*` environment variable, so the agent environment from the dashboard works as it is.
 *
 * With `configFile`, the agent config is read only from that file ({ agentKey, agentId, tenantId, baseUrl,
 * policyKey, environment, sessionId }, the same file the hook's --config reads) and never from the environment,
 * which the agent controls (docs/05 T-37). The agent container sets it to its read-only secret.
 */
export interface AithorizedPluginConfig {
  configFile?: string;
  agentKey?: string;
  agentId?: string;
  tenantId?: string;
  policyKey?: string;
  baseUrl?: string;
  environment?: string;
  sessionId?: string;
  /** How long to wait for a human before blocking (ms). Default 590000; at most 590000. */
  decisionBudgetMs?: number;
}

const str = (v: unknown): string | undefined => (typeof v === 'string' && v.length > 0 ? v : undefined);

export function resolveConfig(
  raw: Record<string, unknown> | undefined,
  env: NodeJS.ProcessEnv,
  readFile: (path: string) => string = (path) => readFileSync(path, 'utf8')
): AithorizedPluginConfig {
  const c = raw ?? {};
  const configFile = str(c.configFile);
  let fromFile: Record<string, unknown> | undefined;
  if (configFile) {
    const parsed = JSON.parse(readFile(configFile)) as unknown;
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error(`${configFile} is not a JSON object`);
    fromFile = parsed as Record<string, unknown>;
  }
  const pick = (key: string, envName: string) =>
    fromFile ? str(fromFile[key]) : str(c[key]) ?? str(env[envName]);
  const resolved: AithorizedPluginConfig = {};
  const set = <K extends keyof AithorizedPluginConfig>(k: K, v: AithorizedPluginConfig[K] | undefined) => {
    if (v !== undefined) resolved[k] = v;
  };
  set('agentKey', pick('agentKey', 'AITHORIZED_AGENT_KEY'));
  set('agentId', pick('agentId', 'AITHORIZED_AGENT_ID'));
  set('tenantId', pick('tenantId', 'AITHORIZED_TENANT_ID'));
  set('policyKey', pick('policyKey', 'AITHORIZED_POLICY_KEY'));
  set('baseUrl', pick('baseUrl', 'AITHORIZED_BASE_URL'));
  set('environment', pick('environment', 'AITHORIZED_ENVIRONMENT'));
  set('sessionId', pick('sessionId', 'AITHORIZED_SESSION_ID'));
  if (typeof c.decisionBudgetMs === 'number' && Number.isFinite(c.decisionBudgetMs)) set('decisionBudgetMs', c.decisionBudgetMs);
  if (configFile) resolved.configFile = configFile;
  return resolved;
}

/**
 * Register the aithorized policy hook. A configuration that cannot build a guard never leaves the agent unguarded:
 * the plugin still registers, and blocks every call with the reason (a plugin that threw here would not load, and
 * the agent would run without it).
 */
export function registerAithorized(
  api: PluginApi,
  deps: { env?: NodeJS.ProcessEnv; guard?: Guard; readFile?: (path: string) => string } = {}
): void {
  const env = deps.env ?? process.env;
  let config: AithorizedPluginConfig = {};
  let configError: Error | undefined;
  try {
    config = resolveConfig(api.pluginConfig, env, deps.readFile);
  } catch (err) {
    configError = err as Error;
  }
  const budgetMs = Math.min(Math.max(config.decisionBudgetMs ?? DEFAULT_BUDGET_MS, 1_000), DEFAULT_BUDGET_MS);
  const log = (line: string) => (api.logger?.info ? api.logger.info(line) : process.stderr.write(`${line}\n`));

  const notice = ignoredLocalPauseNotice(process.cwd(), env);
  if (notice) (api.logger?.warn ?? log)(notice);

  let guard: Guard;
  try {
    if (configError) throw configError;
    guard =
      deps.guard ??
      new Aithorized({
        ...aithorizedConfigFromEnv({
          ...(config.agentKey ? { agentKey: config.agentKey } : {}),
          ...(config.agentId ? { agentId: config.agentId } : {}),
          ...(config.tenantId ? { tenantId: config.tenantId } : {}),
          ...(config.policyKey ? { policyKey: config.policyKey } : {}),
          ...(config.baseUrl ? { baseUrl: config.baseUrl } : {}),
          ...(config.environment ? { environment: config.environment } : {}),
          ...(config.sessionId ? { sessionId: config.sessionId } : {})
        }),
        livePolicyUpdates: true
      });
  } catch (err) {
    const reason = `[aithorized] The plugin is not configured (${(err as Error).message}). The action was not executed.`;
    (api.logger?.warn ?? log)(reason);
    api.on('before_tool_call', async () => ({ block: true, blockReason: reason }), { priority: -1000 });
    return;
  }

  // Lowest priority: runs after other policy plugins, so a block from any of them still wins. The host timeout
  // leaves room for the budget; the operator must also raise OpenClaw's own cap (see the docs).
  api.on('before_tool_call', createBeforeToolCall(guard, { budgetMs, log }), {
    priority: -1000,
    timeoutMs: Math.min(budgetMs + BUDGET_MARGIN_MS, HOST_MAX_TIMEOUT_MS)
  });
}
