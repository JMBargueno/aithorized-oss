import { readFileSync } from 'node:fs';
import process from 'node:process';
import { pathToFileURL } from 'node:url';
import { Aithorized } from '@aithorized/sdk';
import { parseBrokerConfig, startBroker } from './broker.js';
import { aithorizedConfigFromEnv } from './config.js';

/**
 * aithorized-mcp-broker --config <servers.json> --agent-config <agent.json> --socket-dir <dir>
 *
 * Runs as its own user (the agent container starts it before dropping to the agent). The agent config is the same
 * file the hook reads ({ agentKey, agentId, tenantId, baseUrl, policyKey }); nothing comes from the environment
 * except the base PATH and HOME handed to the MCP servers.
 */
export interface BrokerArgs {
  config: string;
  agentConfig: string;
  socketDir: string;
}

export function parseBrokerArgs(argv: string[]): BrokerArgs {
  const value = (flag: string): string => {
    const i = argv.indexOf(flag);
    const v = i === -1 ? undefined : argv[i + 1];
    if (!v) throw new Error('usage: aithorized-mcp-broker --config <servers.json> --agent-config <agent.json> --socket-dir <dir>');
    return v;
  };
  return { config: value('--config'), agentConfig: value('--agent-config'), socketDir: value('--socket-dir') };
}

export async function runBroker(argv: string[]): Promise<void> {
  const args = parseBrokerArgs(argv);
  const log = (line: string): void => {
    process.stderr.write(`${line}\n`);
  };
  const agent = JSON.parse(readFileSync(args.agentConfig, 'utf8')) as Record<string, unknown>;
  const field = (k: string): string | undefined => (typeof agent[k] === 'string' ? (agent[k] as string) : undefined);
  const env: Parameters<typeof aithorizedConfigFromEnv>[0] = {};
  for (const k of ['agentKey', 'agentId', 'tenantId', 'baseUrl', 'environment', 'policyKey'] as const) {
    const v = field(k);
    if (v) env[k] = v;
  }
  const guard = new Aithorized({ ...aithorizedConfigFromEnv(env), livePolicyUpdates: true });
  const config = parseBrokerConfig(readFileSync(args.config, 'utf8'));
  const baseEnv: NodeJS.ProcessEnv = { PATH: process.env.PATH ?? '/usr/local/bin:/usr/bin:/bin', HOME: process.env.HOME ?? '/' };
  await startBroker({ config, guard, socketDir: args.socketDir, baseEnv, log });
  log(`[aithorized-mcp-broker] ready: ${Object.keys(config.servers).join(', ') || '(no servers)'}`);
}

const entryPath = process.argv[1] ? pathToFileURL(process.argv[1]).href : '';
if (entryPath && import.meta.url === entryPath) {
  runBroker(process.argv.slice(2)).catch((err: unknown) => {
    process.stderr.write(`[aithorized-mcp-broker] ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  });
}
