import process from 'node:process';
import { ignoredLocalPauseNotice } from '@aithorized/core/kill-switch';
import { Aithorized } from '@aithorized/sdk';
import { aithorizedConfigFromEnv, parseToolsJson } from './config.js';
import { agentEnvFrom, readAgentConfigFile } from './config-file.js';
import { parseGenericPayload, runGeneric } from './generic.js';
import { runHook, type HookRunOptions } from './handler.js';
import { parseHookPayload } from './payload.js';

/** Read the full stdin payload (the Claude Code hook JSON). */
export function readStdin(): Promise<string> {
  return new Promise((resolve, reject) => {
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
      data += chunk;
    });
    process.stdin.on('end', () => resolve(data));
    process.stdin.on('error', reject);
  });
}

/** `claude-code`: Claude Code's PreToolUse protocol. `generic`: the neutral protocol of generic.ts (Hermes Agent). */
const SUPPORTED_FRAMEWORKS = new Set(['claude-code', 'generic']);

/**
 * The host kills the hook at its own timeout and may then run the call (docs/05 T-33), so the hook must decide
 * first. `--timeout <seconds>` is that host timeout (the same number as `"timeout"` in Claude Code's hook config).
 * Without it the hook assumes 60 s, the safe side: a longer real timeout only means approvals get less time.
 */
export const DEFAULT_HOST_TIMEOUT_SECONDS = 60;

/** How long the hook may wait for a human: the host timeout minus a margin (10 s, or half of a very short timeout). */
export function maxWaitMsFor(hostTimeoutSeconds: number): number {
  const margin = Math.min(10, hostTimeoutSeconds / 2);
  return Math.floor((hostTimeoutSeconds - margin) * 1000);
}

/**
 * `--timeout <seconds>`: the host's hook timeout. `--config <path>`: a root-owned agent config file written by
 * `aithorized install --system`; with it, trust-deciding settings never come from the environment (config-file.ts).
 */
export function parseHookArgs(argv: string[]): { framework: string; hostTimeoutSeconds: number; configPath?: string } {
  const [framework = 'claude-code', ...rest] = argv;
  let hostTimeoutSeconds = DEFAULT_HOST_TIMEOUT_SECONDS;
  let configPath: string | undefined;
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i]!;
    const flag = arg.startsWith('--') ? arg.split('=')[0]! : arg;
    const value = arg.includes('=') ? arg.slice(arg.indexOf('=') + 1) : rest[++i];
    if (flag === '--timeout') {
      const seconds = Number(value);
      if (value === undefined || !Number.isFinite(seconds) || seconds < 2 || seconds > 86_400) {
        throw new Error(`--timeout must be the hook's timeout in seconds (2 to 86400), got ${value ?? 'nothing'}`);
      }
      hostTimeoutSeconds = seconds;
    } else if (flag === '--config') {
      if (!value) throw new Error('--config needs a path');
      configPath = value;
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }
  return configPath === undefined ? { framework, hostTimeoutSeconds } : { framework, hostTimeoutSeconds, configPath };
}

/** Wire the hook: read stdin payload, run the guard, write the decision to stdout. */
export async function runHookCli(argv: string[], env: NodeJS.ProcessEnv = process.env): Promise<void> {
  const { framework, hostTimeoutSeconds, configPath } = parseHookArgs(argv);
  if (!SUPPORTED_FRAMEWORKS.has(framework)) {
    throw new Error(`unsupported hook framework: ${framework} (supported: ${[...SUPPORTED_FRAMEWORKS].join(', ')})`);
  }

  // The local kill-switch of spec 005 no longer pauses the hook (docs/05 T-30): pausing is a signed action from
  // the phone, carried in the policy bundle. Tell whoever set the file or variable. The hook runs where Claude Code
  // started it, in the project directory, so its cwd is where the lookup starts.
  const notice = ignoredLocalPauseNotice(process.cwd(), env);
  if (notice) process.stderr.write(`${notice}\n`);

  const log = (line: string): void => {
    process.stderr.write(`${line}\n`);
  };

  const { agent, toolsJson } = agentEnvFrom(configPath === undefined ? undefined : readAgentConfigFile(configPath), env);
  const aithorized = new Aithorized({ ...aithorizedConfigFromEnv(agent), maxWaitMs: maxWaitMsFor(hostTimeoutSeconds) });

  const raw = await readStdin();
  const tools = parseToolsJson(toolsJson);
  if (framework === 'generic') {
    const decision = await runGeneric(parseGenericPayload(raw), { guard: aithorized, log, ...(tools ? { tools } : {}) });
    await flushObservationsBounded(aithorized);
    process.stdout.write(JSON.stringify(decision) + '\n');
    process.exit(0);
  }
  const payload = parseHookPayload(raw);
  const hookOptions: HookRunOptions = { guard: aithorized, log };
  if (tools) hookOptions.tools = tools;
  const { output, exitCode } = await runHook(payload, hookOptions);
  await flushObservationsBounded(aithorized);
  process.stdout.write(JSON.stringify(output) + '\n');
  process.exit(exitCode);
}

/** Flush Shadow-Mode observations before process.exit, bounded so a slow backend never blocks the hook. */
async function flushObservationsBounded(client: { flushObservations(): Promise<void> }, timeoutMs = 1500): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      client.flushObservations(),
      new Promise<void>((resolve) => {
        timer = setTimeout(resolve, timeoutMs);
      })
    ]);
  } catch {
    // Shadow Mode never blocks or fails the hook.
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/**
 * Claude Code blocks a tool call only on exit code 2 (or an explicit `deny`); any other failure lets the
 * call run. So every error outside `runHook` (bad config, unreadable payload, a crash) must end here:
 * reason on stderr, which Claude reads, and exit 2. Fail closed.
 */
export const BLOCK_EXIT_CODE = 2;

export function failClosed(err: unknown): number {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[aithorized] The hook could not decide on this call (${message}). It was not executed.\n`);
  return BLOCK_EXIT_CODE;
}

/** Entry point of the bundled hook (bin/hook.js calls it): any error ends in exit 2. */
export function main(argv: string[]): void {
  process.on('uncaughtException', (err) => process.exit(failClosed(err)));
  process.on('unhandledRejection', (err) => process.exit(failClosed(err)));
  runHookCli(argv).catch((err: unknown) => process.exit(failClosed(err)));
}
