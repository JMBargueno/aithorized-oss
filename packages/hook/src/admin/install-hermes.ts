import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { agentConfigFromEnvFile } from './envfile.js';

export interface HermesInstallOptions {
  /** Package directory holding `dist/hermes/aithorized/`. */
  packageDir: string;
  /** User home directory (defaults to `homedir()`). */
  homeDir: string;
  /** Hermes home directory (defaults to `<homeDir>/.hermes`). */
  hermesDir?: string;
  /** Optional path to the `agent.env` file copied from the dashboard; validated and written to `~/.config/aithorized/agent.env` (0600). */
  envFile?: string;
  /** Write systemd user drop-ins for `hermes-serve.service` and `hermes-gateway.service`. */
  systemd?: boolean;
  /** Optional timeout in seconds (default 600). */
  timeoutSeconds?: number;
  dryRun?: boolean;
}

export interface HermesInstallResult {
  sourceDir: string;
  targetDir: string;
  files: string[];
  timeoutChanged: boolean;
  agentEnvPath?: string;
  systemdDropIns: string[];
}

const PLUGIN_FILES = ['__init__.py', 'plugin.yaml'] as const;
const SYSTEMD_SERVICES = ['hermes-serve.service', 'hermes-gateway.service'] as const;
const DEFAULT_TIMEOUT = 600;

export function hasHermesTimeout(configYaml: string, minSeconds = DEFAULT_TIMEOUT): boolean {
  const match = configYaml.match(/^\s*hook_callback_timeout:\s*(\d+)/m);
  return match !== null && Number(match[1]) >= minSeconds;
}

/** Ensure `plugins.hook_callback_timeout` is at least `timeout` in Hermes's `config.yaml` without duplicating keys. */
export function ensureHermesTimeout(configYaml: string, timeout = DEFAULT_TIMEOUT): { updated: string; changed: boolean } {
  const existing = configYaml.match(/^([ \t]*hook_callback_timeout:[ \t]*)(\d+)(.*)$/m);
  if (existing) {
    if (Number(existing[2]) >= timeout) return { updated: configYaml, changed: false };
    return {
      updated: configYaml.replace(/^([ \t]*hook_callback_timeout:[ \t]*)\d+(.*)$/m, `$1${timeout}$2`),
      changed: true
    };
  }
  const pluginsHeader = configYaml.match(/^plugins:[ \t]*(?:#.*)?$/m);
  if (pluginsHeader) {
    return {
      updated: configYaml.replace(/^(plugins:[ \t]*(?:#.*)?)$/m, `$1\n  hook_callback_timeout: ${timeout}`),
      changed: true
    };
  }
  const trimmed = configYaml.trimEnd();
  const block = `plugins:\n  hook_callback_timeout: ${timeout}\n`;
  return { updated: trimmed ? `${trimmed}\n\n${block}` : block, changed: true };
}

function writeAtomic(path: string, content: string, mode: number): void {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.aithorized-tmp-${process.pid}`;
  writeFileSync(tmp, content, { mode });
  chmodSync(tmp, mode);
  renameSync(tmp, path);
}

function formatAgentEnv(envFilePath: string): string {
  const cfg = agentConfigFromEnvFile(readFileSync(envFilePath, 'utf8'));
  const lines = [
    `AITHORIZED_BASE_URL=${cfg.baseUrl}`,
    `AITHORIZED_TENANT_ID=${cfg.tenantId}`,
    `AITHORIZED_AGENT_ID=${cfg.agentId}`,
    `AITHORIZED_AGENT_KEY=${cfg.agentKey}`,
    `AITHORIZED_POLICY_KEY=${cfg.policyKey}`
  ];
  return `${lines.join('\n')}\n`;
}

/**
 * Install the bundled Hermes Agent plugin, ensure `plugins.hook_callback_timeout`, optionally validate and install
 * `~/.config/aithorized/agent.env` (`0600`), and optionally write systemd user drop-ins for `hermes-serve` and `hermes-gateway`.
 */
export function installHermes(opts: HermesInstallOptions, log: (line: string) => void = () => {}): HermesInstallResult {
  const hermesDir = opts.hermesDir ?? join(opts.homeDir, '.hermes');
  const timeout = opts.timeoutSeconds ?? DEFAULT_TIMEOUT;
  const distSource = join(opts.packageDir, 'dist', 'hermes', 'aithorized');
  const repoSource = join(opts.packageDir, '..', 'hermes', 'aithorized');
  const sourceDir = existsSync(distSource) ? distSource : repoSource;
  for (const file of PLUGIN_FILES) {
    if (!existsSync(join(sourceDir, file))) {
      throw new Error(`Hermes plugin file missing at ${join(sourceDir, file)}. Reinstall @aithorized/hook or copy packages/hermes/aithorized manually.`);
    }
  }

  const targetDir = join(hermesDir, 'plugins', 'aithorized');
  if (!opts.dryRun) {
    mkdirSync(targetDir, { recursive: true });
    for (const file of PLUGIN_FILES) {
      copyFileSync(join(sourceDir, file), join(targetDir, file));
    }
  }
  log(`${opts.dryRun ? 'Would copy' : 'Copied'} Hermes plugin to ${targetDir}`);

  const configPath = join(hermesDir, 'config.yaml');
  const configText = existsSync(configPath) ? readFileSync(configPath, 'utf8') : '';
  const { updated, changed } = ensureHermesTimeout(configText, timeout);
  if (changed && !opts.dryRun) {
    writeAtomic(configPath, updated, 0o600);
  }
  if (changed) {
    log(`${opts.dryRun ? 'Would set' : 'Set'} plugins.hook_callback_timeout: ${timeout} in ${configPath}`);
  } else {
    log(`plugins.hook_callback_timeout already >= ${timeout} in ${configPath}`);
  }

  let agentEnvPath: string | undefined;
  const defaultEnvPath = join(opts.homeDir, '.config', 'aithorized', 'agent.env');
  if (opts.envFile) {
    const formatted = formatAgentEnv(opts.envFile);
    agentEnvPath = defaultEnvPath;
    if (!opts.dryRun) {
      mkdirSync(dirname(defaultEnvPath), { recursive: true, mode: 0o700 });
      chmodSync(dirname(defaultEnvPath), 0o700);
      writeAtomic(defaultEnvPath, formatted, 0o600);
    }
    log(`${opts.dryRun ? 'Would write' : 'Wrote'} validated credentials to ${defaultEnvPath} (chmod 600)`);
  }

  const systemdDropIns: string[] = [];
  if (opts.systemd) {
    const systemdUserDir = join(opts.homeDir, '.config', 'systemd', 'user');
    const dropInBody = [
      '[Service]',
      'EnvironmentFile=%h/.config/aithorized/agent.env',
      'Environment="PATH=%h/.npm-global/bin:/usr/local/bin:/usr/bin:/bin"'
    ].join('\n') + '\n';
    for (const svc of SYSTEMD_SERVICES) {
      const dropInPath = join(systemdUserDir, `${svc}.d`, 'aithorized.conf');
      systemdDropIns.push(dropInPath);
      if (!opts.dryRun) {
        writeAtomic(dropInPath, dropInBody, 0o644);
      }
      log(`${opts.dryRun ? 'Would write' : 'Wrote'} systemd drop-in ${dropInPath}`);
    }
  }

  log('Next steps:');
  log('  1. Enable the plugin:');
  log('       hermes plugins enable aithorized');
  let step = 2;
  if (opts.envFile && resolve(opts.envFile) !== resolve(defaultEnvPath)) {
    log(`  ${step++}. Remove the temporary env file: rm ${opts.envFile}`);
  } else if (!opts.envFile && !existsSync(defaultEnvPath)) {
    log(`  ${step++}. Save the AITHORIZED_* block from Agents -> Connect an agent into ${defaultEnvPath} (chmod 600).`);
  }
  if (opts.systemd) {
    log(`  ${step++}. Reload and restart the systemd services:`);
    log('       systemctl --user daemon-reload');
    log('       systemctl --user restart hermes-serve.service hermes-gateway.service');
  }
  log(`  ${step}. Verify with: aithorized doctor --hermes`);

  return {
    sourceDir,
    targetDir,
    files: [...PLUGIN_FILES],
    timeoutChanged: changed,
    ...(agentEnvPath ? { agentEnvPath } : {}),
    systemdDropIns
  };
}
