import { execFileSync } from 'node:child_process';
import { accessSync, constants, existsSync, readFileSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';
import { homedir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { agentConfigFromEnvFile } from './envfile.js';
import { runDoctor } from './doctor.js';
import { runHermesDoctor } from './doctor-hermes.js';
import { installHermes } from './install-hermes.js';
import { installSystem, PROFILES, uninstallSystem, type Profile } from './install.js';
import { principalFor, realFs } from './perms.js';
import { runPacksApply, runPacksList, runPolicyTest } from './policy-cmd.js';
import { defaultUpdateDeps, runUpdate } from './update.js';

declare const __AITHORIZED_VERSION__: string;

const USAGE = `aithorized install --system --user <name> (--env-file <path> | --config-path <absolute path>) [--timeout 600] [--profile balanced|strict]
                     [--managed-hooks-only] [--node <absolute path>] [--hook-dir <path>] [--dry-run]
aithorized install --hermes [--env-file <path>] [--systemd] [--hermes-dir <path>] [--timeout 600] [--dry-run]
aithorized doctor [--hermes] [--online] [--json]
aithorized update [--check] [--hermes-dir <path>] [--dry-run] [--json]
aithorized uninstall --system
aithorized help
aithorized --version`;

export const HELP_TEXT = `aithorized — out-of-band human approval & policy guardrail for AI agents

Commands:
  install --system     Install root-owned Claude Code hook & config (Linux/macOS, requires sudo)
                         Flags: --user <name>, --env-file <path> | --config-path <path>,
                                --timeout <sec>, --profile balanced|strict, --managed-hooks-only, --hook-dir <path>, --dry-run
  install --hermes     Install the Hermes Agent plugin, timeout config, and optional systemd drop-ins
                         Flags: --env-file <path>, --systemd, --hermes-dir <path>, --timeout <sec>, --dry-run
  doctor               Verify installation, file permissions, and optional API connectivity
                         Flags: --hermes, --online, --json
  update               Check installed @aithorized/* npm packages and update outdated ones
                         Flags: --check (only check), --hermes-dir <path>, --dry-run, --json
  uninstall --system   Remove a root-owned system installation (requires sudo)
  help                 Show this help message (also -h, --help)
  --version            Print the installed @aithorized/cli version

Links:
  Dashboard:  https://app.aithorized.dev
  Docs:       https://docs.aithorized.dev
  Website:    https://aithorized.dev`;

function flags(args: string[]): Map<string, string | true> {
  const out = new Map<string, string | true>();
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (!arg.startsWith('--')) throw new Error(`unexpected argument: ${arg}\n${USAGE}`);
    const [name, inline] = arg.includes('=') ? [arg.slice(0, arg.indexOf('=')), arg.slice(arg.indexOf('=') + 1)] : [arg, undefined];
    const takesValue = [
      '--user',
      '--env-file',
      '--config-path',
      '--timeout',
      '--profile',
      '--node',
      '--hook-dir',
      '--hermes-dir',
      '--tool',
      '--args',
      '--command',
      '--policy',
      '--env',
      '--agent',
      '--pack',
      '--mode'
    ].includes(name!);
    out.set(name!, takesValue ? (inline ?? args[++i] ?? '') : true);
  }
  return out;
}

const str = (v: string | true | undefined) => (typeof v === 'string' && v.length > 0 ? v : undefined);

/** Locate `@aithorized/hook` (whose `bin/hook.js` and `dist/hook.mjs` are copied into the system install). */
export function resolveHookPackage(override?: string): { packageDir: string; version: string } {
  const packageDir = override ?? dirname(createRequire(import.meta.url).resolve('@aithorized/hook/package.json'));
  const pkg = JSON.parse(readFileSync(join(packageDir, 'package.json'), 'utf8')) as { version?: string };
  if (!pkg.version) throw new Error(`@aithorized/hook package.json at ${packageDir} has no version`);
  return { packageDir, version: pkg.version };
}

/** Entry point of `aithorized` (bin/aithorized.js). Exit code 1 on any failure. */
export async function main(argv: string[], log: (line: string) => void = (line) => process.stdout.write(`${line}\n`)): Promise<number> {
  const [command, ...rest] = argv;
  if (!command || command === 'help' || command === '--help' || command === '-h') {
    log(HELP_TEXT);
    return 0;
  }
  if (command === '--version' || command === '-v') {
    log(typeof __AITHORIZED_VERSION__ === 'string' ? __AITHORIZED_VERSION__ : '0.0.0');
    return 0;
  }
  if (rest.includes('--help') || rest.includes('-h')) {
    log(HELP_TEXT);
    return 0;
  }

  if (command === 'policy') {
    const [subcommand, ...subRest] = rest;
    if (subcommand !== 'test') {
      throw new Error(`usage: aithorized policy test --tool <name> [--args <json> | --command <cmd>] [--policy <path>] [--env <env>] [--agent <id>] [--json]`);
    }
    const sf = flags(subRest);
    const tool = str(sf.get('--tool'));
    if (!tool) throw new Error('--tool <name> is required');
    return runPolicyTest(
      {
        tool,
        argsJson: str(sf.get('--args')),
        command: str(sf.get('--command')),
        policyPath: str(sf.get('--policy')),
        environment: str(sf.get('--env')),
        agentId: str(sf.get('--agent')),
        json: sf.has('--json')
      },
      log
    );
  }

  if (command === 'packs') {
    const [subcommand, ...subRest] = rest;
    const sf = flags(subRest);
    if (subcommand === 'list') {
      return runPacksList(sf.has('--json'), log);
    }
    if (subcommand === 'apply') {
      const packId = str(sf.get('--pack'));
      const policyPath = str(sf.get('--policy'));
      if (!packId || !policyPath) {
        throw new Error('usage: aithorized packs apply --pack <id> --policy <path> [--mode observe|enforce] [--dry-run] [--json]');
      }
      const mode = str(sf.get('--mode')) as 'observe' | 'enforce' | undefined;
      if (mode && mode !== 'observe' && mode !== 'enforce') {
        throw new Error('--mode must be observe or enforce');
      }
      return runPacksApply(
        {
          packId,
          policyPath,
          mode,
          dryRun: sf.has('--dry-run'),
          json: sf.has('--json')
        },
        log
      );
    }
    throw new Error('usage: aithorized packs <list|apply>');
  }

  const f = flags(rest);
  const packageDir = join(dirname(fileURLToPath(import.meta.url)), '..');

  if (command === 'install') {
    if (f.has('--hermes')) {
      const homeDir = homedir();
      const hermesDir = str(f.get('--hermes-dir'));
      const envFile = str(f.get('--env-file'));
      const timeoutSeconds = Number(str(f.get('--timeout')) ?? '600');
      if (!Number.isInteger(timeoutSeconds) || timeoutSeconds < 30 || timeoutSeconds > 3600) throw new Error('--timeout must be 30 to 3600 seconds');
      installHermes(
        {
          packageDir,
          homeDir,
          ...(hermesDir ? { hermesDir } : {}),
          ...(envFile ? { envFile } : {}),
          systemd: f.has('--systemd'),
          timeoutSeconds,
          dryRun: f.has('--dry-run')
        },
        log
      );
      return 0;
    }
    if (!f.has('--system')) throw new Error(`pass --system or --hermes\n${USAGE}`);
    const userName = str(f.get('--user')) ?? process.env.SUDO_USER;
    if (!userName) throw new Error('--user <name>: the user the agent runs as (defaults to $SUDO_USER)');
    const envFile = str(f.get('--env-file'));
    const configPath = str(f.get('--config-path'));
    if (!envFile === !configPath) {
      throw new Error('give --env-file <path> (the agent environment from the dashboard) or --config-path <absolute path> (an agent config managed elsewhere, such as a Docker secret)');
    }
    const profile = (str(f.get('--profile')) ?? 'balanced') as Profile;
    if (!(profile in PROFILES)) throw new Error('--profile must be balanced or strict');
    const timeoutSeconds = Number(str(f.get('--timeout')) ?? '600');
    if (!Number.isInteger(timeoutSeconds) || timeoutSeconds < 30 || timeoutSeconds > 3600) throw new Error('--timeout must be 30 to 3600 seconds');
    const hookPkg = resolveHookPackage(str(f.get('--hook-dir')));
    const result = installSystem(
      {
        platform: process.platform,
        user: principalFor(userName),
        nodePath: str(f.get('--node')) ?? process.execPath,
        packageDir: hookPkg.packageDir,
        version: hookPkg.version,
        timeoutSeconds,
        profile,
        managedHooksOnly: f.has('--managed-hooks-only'),
        agentConfig: envFile ? agentConfigFromEnvFile(readFileSync(envFile, 'utf8')) : { path: configPath! },
        dryRun: f.has('--dry-run')
      },
      { fs: realFs, isRoot: process.getuid?.() === 0, log, now: Date.now }
    );
    if (f.has('--dry-run')) log(result.managedSettings);
    log(envFile ? `Done. Delete ${envFile} (it holds the agent key), then run as ${userName}: aithorized doctor` : `Done. Run as ${userName}: aithorized doctor`);
    return 0;
  }

  if (command === 'uninstall') {
    if (!f.has('--system')) throw new Error(USAGE);
    uninstallSystem({ platform: process.platform }, { isRoot: process.getuid?.() === 0, log, now: Date.now });
    return 0;
  }

  if (command === 'doctor') {
    if (f.has('--hermes')) {
      const home = homedir();
      const hermesDir = str(f.get('--hermes-dir'));
      const checks = await runHermesDoctor(
        {
          platform: process.platform,
          home,
          ...(hermesDir ? { hermesDir } : {}),
          readFile: (p) => {
            try {
              return readFileSync(p, 'utf8');
            } catch {
              return undefined;
            }
          },
          exists: (p) => existsSync(p),
          fileMode: (p) => {
            try {
              return statSync(p).mode;
            } catch {
              return undefined;
            }
          },
          findHookBinary: () => {
            const bin = process.platform === 'win32' ? 'aithorized-hook.cmd' : 'aithorized-hook';
            const pathDirs = (process.env.PATH ?? '').split(delimiter).filter(Boolean);
            const fallbackDirs = process.platform === 'win32' ? [] : [join(home, '.npm-global', 'bin'), join(home, '.local', 'bin'), '/usr/local/bin'];
            return [...pathDirs, ...fallbackDirs].map((d) => join(d, bin)).find((p) => existsSync(p));
          },
          fetchOk: async (url) => (await fetch(url, { signal: AbortSignal.timeout(5000) })).ok
        },
        { online: f.has('--online') }
      );
      if (f.has('--json')) log(JSON.stringify(checks, null, 2));
      else for (const c of checks) log(`${c.status.padEnd(4)}  ${c.message}`);
      return checks.some((c) => c.status === 'FAIL') ? 1 : 0;
    }
    const checks = await runDoctor(
      {
        platform: process.platform,
        uid: process.getuid?.() ?? -1,
        home: homedir(),
        cwd: process.cwd(),
        readFile: (p) => {
          try {
            return readFileSync(p, 'utf8');
          } catch {
            return undefined;
          }
        },
        exists: (p) => existsSync(p),
        canWrite: (p) => {
          try {
            accessSync(p, constants.W_OK);
            return true;
          } catch {
            return false;
          }
        },
        sudoWithoutPassword: () => {
          try {
            execFileSync('sudo', ['-n', 'true'], { stdio: 'ignore', timeout: 5000 });
            return true;
          } catch {
            return false;
          }
        },
        fetchOk: async (url) => (await fetch(url, { signal: AbortSignal.timeout(5000) })).ok,
        claudeVersion: () => {
          try {
            return execFileSync('claude', ['--version'], { encoding: 'utf8', timeout: 10_000, stdio: ['ignore', 'pipe', 'ignore'] });
          } catch {
            return undefined;
          }
        }
      },
      { online: f.has('--online') }
    );
    if (f.has('--json')) log(JSON.stringify(checks, null, 2));
    else for (const c of checks) log(`${c.status.padEnd(4)}  ${c.message}`);
    return checks.some((c) => c.status === 'FAIL') ? 1 : 0;
  }

  if (command === 'update') {
    const version = typeof __AITHORIZED_VERSION__ === 'string' ? __AITHORIZED_VERSION__ : '0.0.0';
    const packageDir = dirname(dirname(fileURLToPath(import.meta.url)));
    const hermesDir = str(f.get('--hermes-dir'));
    const result = await runUpdate(
      {
        check: f.has('--check'),
        dryRun: f.has('--dry-run'),
        json: f.has('--json'),
        ...(hermesDir ? { hermesDir } : {})
      },
      defaultUpdateDeps(version, homedir(), packageDir, log)
    );
    return result.packages.some((p) => p.error) ? 1 : 0;
  }

  throw new Error(USAGE);
}
