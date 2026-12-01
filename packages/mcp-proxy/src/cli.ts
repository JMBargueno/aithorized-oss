import process from 'node:process';
import { pathToFileURL } from 'node:url';
import { Aithorized } from '@aithorized/sdk';
import { aithorizedConfigFromEnv, parseToolsJson } from './config.js';
import { LndjsonDecoder, encodeMessage } from './framing.js';
import { McpProxy, type McpProxyOptions } from './interceptor.js';
import type { JsonRpcMessage } from './jsonrpc.js';
import { StdioChildChannel } from './upstream.js';
import { ignoredLocalPauseNotice } from '@aithorized/core/kill-switch';

export interface ParsedArgs {
  command: string;
  args: string[];
}

/** Parse `--upstream <command> [args...]` from argv. */
export function parseArgs(argv: string[]): ParsedArgs {
  const idx = argv.indexOf('--upstream');
  const command = idx === -1 ? undefined : argv[idx + 1];
  if (command === undefined) {
    throw new Error('usage: aithorized-mcp-proxy --upstream <command> [args...]');
  }
  return { command, args: argv.slice(idx + 2) };
}

/** Wire up the stdio bridge: agent stdin <-> proxy <-> upstream child. */
export function runCli(argv: string[], env: NodeJS.ProcessEnv = process.env): void {
  const { command, args } = parseArgs(argv);
  const log = (line: string): void => {
    process.stderr.write(`${line}\n`);
  };

  const aithorizedEnv: { agentKey?: string; agentId?: string; tenantId?: string; baseUrl?: string; sessionId?: string; environment?: string; policyKey?: string } = {};
  for (const [key, value] of [
    ['agentKey', env.AITHORIZED_AGENT_KEY],
    ['agentId', env.AITHORIZED_AGENT_ID],
    ['tenantId', env.AITHORIZED_TENANT_ID],
    ['baseUrl', env.AITHORIZED_BASE_URL],
    ['sessionId', env.AITHORIZED_SESSION_ID],
    ['environment', env.AITHORIZED_ENVIRONMENT],
    ['policyKey', env.AITHORIZED_POLICY_KEY]
  ] as const) {
    if (value) aithorizedEnv[key] = value;
  }
  const aithorized = new Aithorized({ ...aithorizedConfigFromEnv(aithorizedEnv), livePolicyUpdates: true });

  // The channel and the proxy reference each other; a holder breaks the
  // declaration cycle so both can be `const`.
  const holder: { current: McpProxy | null } = { current: null };
  const upstream = new StdioChildChannel({
    command,
    args,
    shell: true,
    env,
    onMessage: (message) => {
      const current = holder.current;
      if (current) void current.onUpstreamMessage(message);
    },
    onStderr: log,
    onClose: (code) => log(`[aithorized-mcp-proxy] upstream exited (code ${code})`)
  });

  // The local kill-switch of spec 005 no longer pauses the proxy (docs/05 T-30): pausing is a signed action from
  // the phone, carried in the policy bundle. Tell whoever set the file or variable.
  const notice = ignoredLocalPauseNotice(process.cwd(), env);
  if (notice) log(notice);

  const proxyOptions: McpProxyOptions = {
    guard: aithorized,
    upstream,
    emit: (message) => {
      process.stdout.write(encodeMessage(message));
    },
    log
  };
  const tools = parseToolsJson(env.AITHORIZED_TOOLS_JSON);
  if (tools) proxyOptions.tools = tools;
  const proxy = new McpProxy(proxyOptions);
  holder.current = proxy;

  const decoder = new LndjsonDecoder();
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk: string) => {
    for (const message of decoder.feed(chunk)) void proxy.onAgentMessage(message as JsonRpcMessage);
  });
  process.stdin.on('end', () => {
    aithorized.close();
    upstream.close();
    process.exit(0);
  });
  log(`[aithorized-mcp-proxy] started; upstream: ${command}`);
}

// Run only when invoked as the entry point (via the bin shim), not when the
// module is imported by tests or the package index.
const entryPath = process.argv[1] ? pathToFileURL(process.argv[1]).href : '';
if (entryPath && import.meta.url === entryPath) {
  runCli(process.argv.slice(2));
}
