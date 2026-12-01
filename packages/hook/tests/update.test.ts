import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { HELP_TEXT, main } from '../src/admin/main.js';
import { compareSemver, parseNpmListJson, runUpdate, type UpdateDeps } from '../src/admin/update.js';

function makeDeps(overrides: Partial<UpdateDeps> = {}): { deps: UpdateDeps; logs: string[]; installedCalls: string[][]; syncedHermes: Array<{ dir: string; dryRun: boolean }> } {
  const logs: string[] = [];
  const installedCalls: string[][] = [];
  const syncedHermes: Array<{ dir: string; dryRun: boolean }> = [];
  const deps: UpdateDeps = {
    currentHookVersion: '0.1.1',
    homeDir: '/home/tester',
    packageDir: '/usr/local/lib/node_modules/@aithorized/hook',
    platform: 'linux',
    listGlobalPackages: () => ({ '@aithorized/hook': '0.1.1', '@aithorized/mcp-proxy': '0.1.1' }),
    fetchLatestVersion: async (pkg) => (pkg === '@aithorized/hook' ? '0.1.2' : '0.1.1'),
    installGlobalPackages: (specs) => { installedCalls.push(specs); },
    exists: () => false,
    syncHermes: (dir, dryRun) => { syncedHermes.push({ dir, dryRun }); },
    log: (line) => { logs.push(line); },
    ...overrides
  };
  return { deps, logs, installedCalls, syncedHermes };
}

describe('aithorized update', () => {
  it('compares semver versions accurately', () => {
    expect(compareSemver('0.1.2', '0.1.1')).toBe(1);
    expect(compareSemver('0.2.0', '0.1.9')).toBe(1);
    expect(compareSemver('1.0.0', '0.9.9')).toBe(1);
    expect(compareSemver('0.1.1', '0.1.1')).toBe(0);
    expect(compareSemver('0.1.1', '0.1.2')).toBe(-1);
    expect(compareSemver('0.1.2', '0.1.2-rc.1')).toBe(1);
  });

  it('parses npm list -g --depth=0 --json output for @aithorized packages only', () => {
    const out = parseNpmListJson(
      JSON.stringify({
        dependencies: {
          '@aithorized/hook': { version: '0.1.1' },
          '@aithorized/mcp-proxy': { version: '0.1.2' },
          'unrelated-pkg': { version: '9.9.9' }
        }
      })
    );
    expect(out).toEqual({
      '@aithorized/hook': '0.1.1',
      '@aithorized/mcp-proxy': '0.1.2'
    });
  });

  it('--check reports outdated packages without installing', async () => {
    const { deps, installedCalls, logs } = makeDeps();
    const res = await runUpdate({ check: true }, deps);
    expect(installedCalls).toHaveLength(0);
    expect(res.updated).toEqual([]);
    expect(res.packages).toEqual([
      { name: '@aithorized/hook', installed: '0.1.1', latest: '0.1.2', updateAvailable: true },
      { name: '@aithorized/mcp-proxy', installed: '0.1.1', latest: '0.1.1', updateAvailable: false }
    ]);
    expect(logs.some((l) => l.includes('OUTDATED') && l.includes('@aithorized/hook'))).toBe(true);
  });

  it('installs outdated packages, syncs Hermes when installed, and warns on --system install', async () => {
    const { deps, installedCalls, syncedHermes, logs } = makeDeps({
      exists: (p) => p.includes('plugins/aithorized') || p.includes('plugins\\aithorized') || p === '/usr/local/lib/aithorized'
    });
    const res = await runUpdate({}, deps);
    expect(installedCalls).toEqual([['@aithorized/hook@0.1.2']]);
    expect(res.updated).toEqual(['@aithorized/hook@0.1.2']);
    expect(res.hermesSynced).toBe(true);
    expect(syncedHermes).toEqual([{ dir: join('/home/tester', '.hermes'), dryRun: false }]);
    expect(res.systemInstallDetected).toBe(true);
    expect(logs.some((l) => l.includes('Hermes plugin synced'))).toBe(true);
    expect(logs.some((l) => l.includes('sudo aithorized install --system'))).toBe(true);
  });

  it('--dry-run previews install and Hermes sync without mutating', async () => {
    const { deps, installedCalls, syncedHermes, logs } = makeDeps({
      exists: (p) => p.includes('plugins/aithorized') || p.includes('plugins\\aithorized')
    });
    const res = await runUpdate({ dryRun: true }, deps);
    expect(installedCalls).toHaveLength(0);
    expect(res.updated).toEqual([]);
    expect(syncedHermes).toEqual([{ dir: join('/home/tester', '.hermes'), dryRun: true }]);
    expect(logs.some((l) => l.includes('Would run: npm install -g @aithorized/hook@0.1.2'))).toBe(true);
  });

  it('prints help with all commands and official links', async () => {
    for (const argv of [[], ['help'], ['--help'], ['-h'], ['update', '--help']]) {
      const lines: string[] = [];
      const code = await main(argv, (l) => lines.push(l));
      expect(code).toBe(0);
      const out = lines.join('\n');
      expect(out).toBe(HELP_TEXT);
      expect(out).toContain('install --system');
      expect(out).toContain('install --hermes');
      expect(out).toContain('doctor');
      expect(out).toContain('update');
      expect(out).toContain('uninstall --system');
      expect(out).toContain('https://app.aithorized.dev');
      expect(out).toContain('https://docs.aithorized.dev');
      expect(out).toContain('https://aithorized.dev');
    }
  });
});
