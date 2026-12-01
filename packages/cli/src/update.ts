import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { installHermes } from './install-hermes.js';
import { systemPaths } from './platform.js';

export const TRACKED_PACKAGES = [
  '@aithorized/cli',
  '@aithorized/hook',
  '@aithorized/mcp-proxy',
  '@aithorized/openclaw',
  '@aithorized/sdk',
  '@aithorized/core'
] as const;

export type TrackedPackage = (typeof TRACKED_PACKAGES)[number];

const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/;
const SAFE_SPEC_RE = /^@aithorized\/[a-z-]+@\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

export interface PackageStatus {
  name: TrackedPackage;
  installed: string;
  latest: string | null;
  updateAvailable: boolean;
  error?: string;
}

export interface UpdateOptions {
  check?: boolean;
  dryRun?: boolean;
  json?: boolean;
  hermesDir?: string;
}

export interface UpdateResult {
  packages: PackageStatus[];
  updated: string[];
  hermesSynced: boolean;
  systemInstallDetected: boolean;
}

export interface UpdateDeps {
  currentHookVersion: string;
  homeDir: string;
  packageDir: string;
  platform: NodeJS.Platform;
  listGlobalPackages: () => Record<string, string>;
  fetchLatestVersion: (pkg: TrackedPackage) => Promise<string | null>;
  installGlobalPackages: (specs: string[]) => void;
  exists: (path: string) => boolean;
  syncHermes: (hermesDir: string, dryRun: boolean, log: (line: string) => void) => void;
  log: (line: string) => void;
}

/** Compare two semver strings (`a` vs `b`). Returns 1 if a > b, -1 if a < b, 0 if equal. */
export function compareSemver(a: string, b: string): -1 | 0 | 1 {
  const ma = SEMVER_RE.exec(a.trim());
  const mb = SEMVER_RE.exec(b.trim());
  if (!ma || !mb) return 0;
  for (let i = 1; i <= 3; i++) {
    const na = Number(ma[i]);
    const nb = Number(mb[i]);
    if (na > nb) return 1;
    if (na < nb) return -1;
  }
  const preA = ma[4];
  const preB = mb[4];
  if (preA === preB) return 0;
  if (preA === undefined) return 1; // release > prerelease
  if (preB === undefined) return -1;
  return preA > preB ? 1 : -1;
}

/** Parse `npm list -g --depth=0 --json` stdout into a map of `@aithorized/*` -> version. */
export function parseNpmListJson(stdout: string): Record<string, string> {
  try {
    const parsed = JSON.parse(stdout) as { dependencies?: Record<string, { version?: unknown }> };
    const deps = parsed.dependencies ?? {};
    const out: Record<string, string> = {};
    for (const pkg of TRACKED_PACKAGES) {
      const v = deps[pkg]?.version;
      if (typeof v === 'string' && SEMVER_RE.test(v)) out[pkg] = v;
    }
    return out;
  } catch {
    return {};
  }
}

function runNpm(args: string[], platform: NodeJS.Platform): string {
  const bin = platform === 'win32' ? 'npm.cmd' : 'npm';
  return execFileSync(bin, args, {
    encoding: 'utf8',
    timeout: 60_000,
    stdio: ['ignore', 'pipe', 'pipe'],
    shell: platform === 'win32'
  });
}

export function defaultUpdateDeps(
  currentHookVersion: string,
  homeDir: string,
  packageDir: string,
  log: (line: string) => void,
  platform: NodeJS.Platform = process.platform
): UpdateDeps {
  return {
    currentHookVersion,
    homeDir,
    packageDir,
    platform,
    listGlobalPackages: () => {
      try {
        return parseNpmListJson(runNpm(['list', '-g', '--depth=0', '--json'], platform));
      } catch {
        return {};
      }
    },
    fetchLatestVersion: async (pkg) => {
      const res = await fetch(`https://registry.npmjs.org/${pkg}/latest`, {
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(5_000)
      });
      if (!res.ok) return null;
      const body = (await res.json()) as { version?: unknown };
      return typeof body.version === 'string' && SEMVER_RE.test(body.version) ? body.version : null;
    },
    installGlobalPackages: (specs) => {
      for (const spec of specs) {
        if (!SAFE_SPEC_RE.test(spec)) throw new Error(`refusing unsafe package spec: ${spec}`);
      }
      runNpm(['install', '-g', ...specs], platform);
    },
    exists: (p) => existsSync(p),
    syncHermes: (hermesDir, dryRun, emit) => {
      installHermes({ homeDir, packageDir, hermesDir, dryRun }, emit);
    },
    log
  };
}

/**
 * Check installed `@aithorized/*` packages against npm and optionally update them.
 * Never touches credentials; refreshes Hermes plugin files if present.
 */
function hasSystemInstall(platform: NodeJS.Platform, exists: (p: string) => boolean): boolean {
  try {
    return exists(systemPaths(platform).installRoot);
  } catch {
    return false;
  }
}

export async function runUpdate(opts: UpdateOptions, deps: UpdateDeps): Promise<UpdateResult> {
  const installedMap = deps.listGlobalPackages();
  if (!installedMap['@aithorized/hook'] && SEMVER_RE.test(deps.currentHookVersion)) {
    installedMap['@aithorized/hook'] = deps.currentHookVersion;
  }

  const installedNames = TRACKED_PACKAGES.filter((p) => installedMap[p] !== undefined);
  const packages: PackageStatus[] = await Promise.all(
    installedNames.map(async (name) => {
      const installed = installedMap[name]!;
      try {
        const latest = await deps.fetchLatestVersion(name);
        if (!latest) return { name, installed, latest: null, updateAvailable: false, error: 'unavailable' };
        return {
          name,
          installed,
          latest,
          updateAvailable: compareSemver(latest, installed) === 1
        };
      } catch {
        return { name, installed, latest: null, updateAvailable: false, error: 'network error' };
      }
    })
  );

  const outdated = packages.filter((p) => p.updateAvailable && p.latest);
  const updated: string[] = [];
  let hermesSynced = false;

  const hermesDir = opts.hermesDir ?? join(deps.homeDir, '.hermes');
  const hermesInstalled = deps.exists(join(hermesDir, 'plugins', 'aithorized'));
  const systemInstallDetected = hasSystemInstall(deps.platform, deps.exists);

  if (!opts.check && outdated.length > 0) {
    const specs = outdated.map((p) => `${p.name}@${p.latest!}`);
    if (opts.dryRun) {
      deps.log(`Would run: npm install -g ${specs.join(' ')}`);
    } else {
      deps.installGlobalPackages(specs);
      updated.push(...specs);
    }

    const hookUpdated = outdated.some((p) => p.name === '@aithorized/hook');
    if (hermesInstalled && hookUpdated) {
      deps.syncHermes(hermesDir, opts.dryRun === true, opts.json ? () => {} : deps.log);
      hermesSynced = true;
    }
  }

  if (opts.json) {
    deps.log(JSON.stringify({ packages, updated, hermesSynced, systemInstallDetected }, null, 2));
    return { packages, updated, hermesSynced, systemInstallDetected };
  }

  for (const p of packages) {
    if (p.error) deps.log(`WARN  ${p.name} ${p.installed} (could not check latest: ${p.error})`);
    else if (p.updateAvailable) deps.log(`OUTDATED  ${p.name} ${p.installed} -> ${p.latest}`);
    else deps.log(`OK    ${p.name} ${p.installed}`);
  }

  if (opts.check) {
    if (outdated.length > 0) deps.log(`\nRun \`aithorized update\` to install ${outdated.length} update(s).`);
    else deps.log('\nAll installed @aithorized packages are up to date.');
  } else if (updated.length > 0) {
    deps.log(`\nUpdated: ${updated.join(', ')}`);
    if (hermesSynced) deps.log('Hermes plugin synced. Restart hermes-gateway / hermes-serve if running as a service.');
    if (systemInstallDetected) deps.log('System install detected: run `sudo aithorized install --system ...` to refresh root-owned files.');
  } else if (outdated.length === 0) {
    deps.log('\nAll installed @aithorized packages are up to date.');
  }

  return { packages, updated, hermesSynced, systemInstallDetected };
}
