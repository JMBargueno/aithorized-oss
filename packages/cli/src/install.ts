import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, posix } from 'node:path';
import type { AgentConfigFile } from '@aithorized/sdk';
import { mergeManagedSettings, removeFromManagedSettings, type ManagedHook } from './managed.js';
import { realFs, writableInChain, type FsProbe, type Principal } from './perms.js';
import { systemPaths, under, type SystemPaths } from './platform.js';

/**
 * `aithorized install --system` (docs/05 T-28, T-29, T-37): the hook and its agent config in root-owned places, wired
 * through Claude Code's managed settings, so the user the agent runs as can neither edit nor remove it.
 */
export const PROFILES = { balanced: 'Bash|mcp__.*', strict: 'Bash|Write|Edit|mcp__.*' } as const;
export type Profile = keyof typeof PROFILES;

export interface InstallOptions {
  platform: NodeJS.Platform;
  /** The user the agent runs as. */
  user: Principal;
  /** Absolute path of the node binary the hook runs with (never a PATH lookup: dotfiles can change PATH). */
  nodePath: string;
  /** The `@aithorized/hook` package directory holding `bin/hook.js` and `dist/hook.mjs`. */
  packageDir: string;
  version: string;
  timeoutSeconds: number;
  profile: Profile;
  managedHooksOnly: boolean;
  /**
   * Either the agent config to write to the default root-owned file, or the absolute path of one managed elsewhere
   * (a Docker secret mounted read-only, for instance), which the installer only points the hook at.
   */
  agentConfig: AgentConfigFile | { path: string };
  dryRun?: boolean;
  /** Tests only: write under this directory instead of `/`. */
  root?: string;
}

export interface InstallDeps {
  fs: FsProbe;
  isRoot: boolean;
  log: (line: string) => void;
  now: () => number;
}

export interface InstallResult {
  paths: SystemPaths;
  command: string;
  hook: ManagedHook;
  managedSettings: string;
}

const q = (p: string) => `"${p}"`;
/** A deny rule for a path and everything under it (`//` = absolute). Edit rules cover every file-editing tool; Claude
 * Code ignores Write(path) rules and warns about them (seen with 2.1.332). */
const ruleFor = (dir: string) => `Edit(/${dir}/**)`;

export function ourDenyRules(paths: SystemPaths, configPath: string = paths.configFile): string[] {
  const dirs = [posix.dirname(paths.managedSettings), paths.installRoot, posix.dirname(configPath)];
  return [...new Set(dirs)].map((d) => ruleFor(d));
}

function writeAtomic(path: string, content: string | Buffer, mode: number): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o755 });
  const tmp = `${path}.aithorized-tmp-${process.pid}`;
  writeFileSync(tmp, content, { mode });
  chmodSync(tmp, mode);
  renameSync(tmp, path);
}

export function installSystem(opts: InstallOptions, deps: InstallDeps = { fs: realFs, isRoot: process.getuid?.() === 0, log: () => {}, now: Date.now }): InstallResult {
  if (!deps.isRoot && !opts.dryRun) throw new Error('run it as root (sudo aithorized install --system …): it writes root-owned files');
  const paths = systemPaths(opts.platform);
  if (!posix.isAbsolute(opts.nodePath)) throw new Error(`--node must be an absolute path, got ${opts.nodePath}`);
  if (!deps.fs.exists(opts.nodePath)) throw new Error(`node not found at ${opts.nodePath}`);
  if (opts.user.uid === 0) throw new Error('--user must be the user the agent runs as, not root');
  const external = 'path' in opts.agentConfig ? opts.agentConfig.path : undefined;
  if (external !== undefined && !posix.isAbsolute(external)) throw new Error(`--config-path must be absolute, got ${external}`);
  const configPath = external ?? paths.configFile;

  // Everything the hook depends on must be out of the agent user's reach, parent directories included.
  const offenders = writableInChain(
    [opts.nodePath, posix.dirname(paths.installRoot), posix.dirname(paths.managedSettings), posix.dirname(configPath)],
    opts.user,
    deps.fs
  );
  if (offenders.length > 0) {
    throw new Error(
      `${opts.user.name} can write ${offenders.join(', ')}, so it could replace the guardrail. ` +
        'Use a node and directories owned by root (not a version manager under $HOME); on macOS, run the agent as a standard (non-admin) user.'
    );
  }

  const versionDir = posix.join(paths.installRoot, opts.version);
  const hookBin = posix.join(versionDir, 'bin', 'hook.mjs');
  const command = `${q(opts.nodePath)} ${q(hookBin)} claude-code --timeout ${opts.timeoutSeconds} --config ${q(configPath)}`;
  const hook: ManagedHook = { type: 'command', command, timeout: opts.timeoutSeconds, onFailure: 'block' };

  const managedPath = under(opts.root, paths.managedSettings);
  const existing = existsSync(managedPath) ? readFileSync(managedPath, 'utf8') : undefined;
  const managedSettings = mergeManagedSettings(
    existing,
    { matcher: PROFILES[opts.profile], hook, deny: ourDenyRules(paths, configPath), managedHooksOnly: opts.managedHooksOnly },
    paths.installRoot
  );

  if (!opts.dryRun) {
    // The hook files: an .mjs launcher (ESM without a package.json) next to the bundle it imports.
    const launcher = readFileSync(join(opts.packageDir, 'bin', 'hook.js'), 'utf8');
    writeAtomic(under(opts.root, hookBin), launcher, 0o755);
    mkdirSync(under(opts.root, posix.join(versionDir, 'dist')), { recursive: true, mode: 0o755 });
    copyFileSync(join(opts.packageDir, 'dist', 'hook.mjs'), under(opts.root, posix.join(versionDir, 'dist', 'hook.mjs')));
    chmodSync(under(opts.root, posix.join(versionDir, 'dist', 'hook.mjs')), 0o644);
    // Readable by the agent's user (the hook runs as that user); the agent key it holds can only create requests.
    if (external === undefined) writeAtomic(under(opts.root, paths.configFile), JSON.stringify(opts.agentConfig, null, 2) + '\n', 0o644);
    if (existing !== undefined) writeFileSync(`${managedPath}.bak-${deps.now()}`, existing, { mode: 0o644 });
    writeAtomic(managedPath, managedSettings, 0o644);
    deps.log(`installed ${opts.version} in ${versionDir}`);
    deps.log(`agent config: ${configPath}${external !== undefined ? ' (provided, not written)' : ''}`);
    deps.log(`managed settings: ${paths.managedSettings}${existing !== undefined ? ' (previous version backed up)' : ''}`);
  }
  return { paths, command, hook, managedSettings };
}

export function uninstallSystem(
  opts: { platform: NodeJS.Platform; root?: string },
  deps: { isRoot: boolean; log: (line: string) => void; now: () => number } = { isRoot: process.getuid?.() === 0, log: () => {}, now: Date.now }
): void {
  if (!deps.isRoot) throw new Error('run it as root (sudo aithorized uninstall --system)');
  const paths = systemPaths(opts.platform);
  const managedPath = under(opts.root, paths.managedSettings);
  if (existsSync(managedPath)) {
    const existing = readFileSync(managedPath, 'utf8');
    writeFileSync(`${managedPath}.bak-${deps.now()}`, existing, { mode: 0o644 });
    writeAtomic(managedPath, removeFromManagedSettings(existing, paths.installRoot, ourDenyRules(paths)), 0o644);
  }
  rmSync(under(opts.root, paths.installRoot), { recursive: true, force: true });
  rmSync(under(opts.root, paths.configFile), { force: true });
  deps.log('aithorized removed from the managed settings, the install directory and the agent config');
}
