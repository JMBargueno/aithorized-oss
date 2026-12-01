import { posix } from 'node:path';
import { parseAgentConfigFile } from '../config-file.js';
import { aithorizedHooksIn } from './managed.js';
import { chainOf, systemPaths } from './platform.js';

/**
 * `aithorized doctor`: read-only checks of a system install, run as the user the agent runs as (so it sees what the
 * agent could do). It never prints secrets. FAIL means the guardrail can be bypassed or will not run.
 */
export type CheckStatus = 'PASS' | 'WARN' | 'FAIL';
export interface Check {
  status: CheckStatus;
  message: string;
}

export interface DoctorDeps {
  platform: NodeJS.Platform;
  uid: number;
  home: string;
  cwd: string;
  readFile(path: string): string | undefined;
  exists(path: string): boolean;
  /** Can the current user write this path (access W_OK)? */
  canWrite(path: string): boolean;
  /** Does `sudo -n true` succeed (sudo without a password)? */
  sudoWithoutPassword(): boolean;
  fetchOk?(url: string): Promise<boolean>;
  /** `claude --version` output, or undefined when Claude Code is not on PATH. */
  claudeVersion?(): string | undefined;
}

/** Claude Code honours `onFailure` from this version on; older versions let a failed or timed-out hook through. */
export const MIN_CLAUDE_CODE = [2, 1, 295] as const;

export function versionAtLeast(text: string, min: readonly number[]): boolean | undefined {
  const m = /(\d+)\.(\d+)\.(\d+)/.exec(text);
  if (!m) return undefined;
  const v = [Number(m[1]), Number(m[2]), Number(m[3])];
  for (let i = 0; i < 3; i++) if (v[i]! !== min[i]!) return v[i]! > min[i]!;
  return true;
}

/** Parse the managed hook command written by `install --system`. */
export function parseHookCommand(command: string): { node?: string; hookBin?: string; timeout?: number; config?: string } {
  const quoted = [...command.matchAll(/"([^"]+)"/g)].map((m) => m[1]!);
  const timeout = /--timeout[ =](\d+)/.exec(command)?.[1];
  const config = /--config[ =]"([^"]+)"/.exec(command)?.[1];
  const out: { node?: string; hookBin?: string; timeout?: number; config?: string } = {};
  if (quoted[0]) out.node = quoted[0];
  if (quoted[1]) out.hookBin = quoted[1];
  if (timeout) out.timeout = Number(timeout);
  if (config) out.config = config;
  return out;
}

export async function runDoctor(deps: DoctorDeps, opts: { online?: boolean } = {}): Promise<Check[]> {
  const checks: Check[] = [];
  const add = (status: CheckStatus, message: string) => checks.push({ status, message });
  const paths = systemPaths(deps.platform);

  if (deps.uid === 0) add('WARN', 'running as root: run doctor as the user the agent runs as, or the writability checks mean nothing');

  const managedText = deps.readFile(paths.managedSettings);
  if (managedText === undefined) {
    add('FAIL', `no managed settings at ${paths.managedSettings}: run sudo aithorized install --system`);
    return checks;
  }
  const hooks = aithorizedHooksIn(managedText, (c) => c.includes(paths.installRoot));
  if (hooks.length === 0) {
    add('FAIL', `the managed settings have no aithorized hook: run sudo aithorized install --system`);
    return checks;
  }
  if (hooks.length > 1) add('WARN', `${hooks.length} aithorized hooks in the managed settings: every call would ask more than once`);
  add('PASS', 'aithorized hook in the managed settings');

  const hook = hooks[0]!;
  const parsed = parseHookCommand(hook.command);
  if (hook.onFailure === 'block') add('PASS', 'onFailure is "block": a hook that fails or times out blocks the call');
  else add('FAIL', 'onFailure is not "block": a hook that fails or times out would let the call through');
  const claude = deps.claudeVersion?.();
  if (claude !== undefined) {
    const ok = versionAtLeast(claude, MIN_CLAUDE_CODE);
    if (ok === false) add('FAIL', `Claude Code ${claude.trim()} is older than ${MIN_CLAUDE_CODE.join('.')}: it ignores onFailure, so a hook that fails or times out lets the call through`);
    else if (ok === true) add('PASS', `Claude Code ${claude.trim()} honours onFailure`);
  }
  if (parsed.timeout !== undefined && parsed.timeout === hook.timeout) add('PASS', `--timeout ${parsed.timeout} matches the hook timeout`);
  else add('FAIL', `--timeout (${parsed.timeout ?? 'missing'}) does not match the hook timeout (${hook.timeout}): the host could cut the wait short`);
  if (!parsed.node || !posix.isAbsolute(parsed.node)) add('FAIL', 'the hook command does not run node by absolute path');
  else if (!deps.exists(parsed.node)) add('FAIL', `node not found at ${parsed.node}`);
  if (!parsed.hookBin || !deps.exists(parsed.hookBin)) add('FAIL', `the hook is missing (${parsed.hookBin ?? 'no path'})`);
  else add('PASS', `hook installed at ${parsed.hookBin}`);

  const configText = parsed.config ? deps.readFile(parsed.config) : undefined;
  if (!parsed.config) add('FAIL', 'the hook command has no --config: it would read its settings from the environment, which the agent can change');
  else if (configText === undefined) add('FAIL', `agent config not readable at ${parsed.config}`);
  else {
    try {
      parseAgentConfigFile(configText, parsed.config);
      add('PASS', 'agent config present and complete');
    } catch (err) {
      add('FAIL', (err as Error).message);
    }
  }

  // What the agent could change: the files and every directory above them.
  const guarded = [paths.managedSettings, parsed.node, parsed.hookBin, parsed.hookBin ? posix.join(posix.dirname(posix.dirname(parsed.hookBin)), 'dist', 'hook.mjs') : undefined, parsed.config].filter(
    (p): p is string => typeof p === 'string'
  );
  const writable = [...new Set(guarded.flatMap(chainOf))].filter((p) => deps.exists(p) && deps.canWrite(p));
  if (deps.uid !== 0) {
    if (writable.length > 0) add('FAIL', `this user can write ${writable.join(', ')}: the agent could change or replace the guardrail`);
    else add('PASS', 'this user cannot write the hook, its config, node or the managed settings (nor the directories above them)');
  }

  const managed = JSON.parse(managedText) as { permissions?: { disableBypassPermissionsMode?: unknown } };
  if (managed.permissions?.disableBypassPermissionsMode === 'disable') add('PASS', 'bypass-permissions mode is disabled');
  else add('WARN', 'bypass-permissions mode is not disabled in the managed settings');

  if (deps.uid !== 0 && deps.sudoWithoutPassword()) add('FAIL', 'this user can run sudo without a password: the agent could become root and remove the guardrail');

  // A project or user hook left from a local install still runs next to the managed one.
  const leftovers = [
    posix.join(deps.home, '.claude', 'settings.json'),
    posix.join(deps.home, '.claude', 'settings.local.json'),
    posix.join(deps.cwd, '.claude', 'settings.json'),
    posix.join(deps.cwd, '.claude', 'settings.local.json')
  ].filter((p) => aithorizedHooksIn(deps.readFile(p), (c) => c.includes('aithorized-hook')).length > 0);
  if (leftovers.length > 0) add('WARN', `aithorized hooks also in ${leftovers.join(', ')}: remove them, or every call asks twice`);

  if (opts.online && configText && deps.fetchOk) {
    try {
      const base = parseAgentConfigFile(configText).baseUrl ?? 'https://api.aithorized.dev/v1';
      const health = new URL('/health', base).toString();
      add((await deps.fetchOk(health)) ? 'PASS' : 'FAIL', `API reachable at ${new URL(base).origin}`);
    } catch (err) {
      add('FAIL', `API not reachable (${(err as Error).message})`);
    }
  }
  return checks;
}
