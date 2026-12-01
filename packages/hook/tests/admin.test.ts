import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, posix } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { agentConfigFromEnvFile, parseEnvFile } from '../src/admin/envfile.js';
import { runDoctor, parseHookCommand, type DoctorDeps } from '../src/admin/doctor.js';
import { installSystem, ourDenyRules, uninstallSystem } from '../src/admin/install.js';
import { mergeManagedSettings, removeFromManagedSettings, aithorizedHooksIn } from '../src/admin/managed.js';
import { writableBy, writableInChain, type FsProbe, type Principal } from '../src/admin/perms.js';
import { systemPaths } from '../src/admin/platform.js';
import { parseHookArgs } from '../src/cli.js';
import { agentEnvFrom, parseAgentConfigFile } from '../src/config-file.js';

const PKG = fileURLToPath(new URL('..', import.meta.url));
const AGENT: Principal = { name: 'agent', uid: 1000, gids: [1000] };
const POLICY_KEY = JSON.stringify({ keyId: 'policy-v1', publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: 'abc' } });
const ENV_FILE = `AITHORIZED_BASE_URL=https://api.aithorized.dev/v1
AITHORIZED_TENANT_ID=ten_1
AITHORIZED_AGENT_ID=agt_1
AITHORIZED_AGENT_KEY=ak_live_x
AITHORIZED_POLICY_KEY='${POLICY_KEY}'
`;

/** A file system where everything is root-owned 755 unless listed as owned by the agent's user. */
function probe(agentOwned: string[] = [], missing: string[] = []): FsProbe {
  return {
    exists: (p) => !missing.includes(p),
    realpath: (p) => p,
    stat: (p) => (agentOwned.includes(p) ? { uid: 1000, gid: 1000, mode: 0o40755 } : { uid: 0, gid: 0, mode: 0o40755 })
  };
}

describe('agent config: the environment cannot override a config file (T-37)', () => {
  const file = parseAgentConfigFile(JSON.stringify({ agentKey: 'ak_file', agentId: 'agt_file', tenantId: 'ten_file', policyKey: POLICY_KEY, baseUrl: 'https://api.aithorized.dev/v1' }));

  it('with --config, trust-deciding values come only from the file', () => {
    const hostile = {
      AITHORIZED_POLICY_KEY: '{"keyId":"evil"}',
      AITHORIZED_BASE_URL: 'https://evil.example/v1',
      AITHORIZED_AGENT_KEY: 'ak_evil',
      AITHORIZED_TOOLS_JSON: '{"Bash":{}}',
      AITHORIZED_SESSION_ID: 'ses_1'
    };
    const { agent, toolsJson } = agentEnvFrom(file, hostile);
    expect(agent).toEqual({ agentKey: 'ak_file', agentId: 'agt_file', tenantId: 'ten_file', policyKey: POLICY_KEY, baseUrl: 'https://api.aithorized.dev/v1', sessionId: 'ses_1' });
    expect(toolsJson).toBeUndefined();
  });

  it('without --config the environment is used, as before', () => {
    expect(agentEnvFrom(undefined, { AITHORIZED_AGENT_ID: 'agt_env' }).agent).toEqual({ agentId: 'agt_env' });
  });

  it('the hook takes --config with --timeout, and refuses a bare --config', () => {
    expect(parseHookArgs(['claude-code', '--timeout', '600', '--config', '/etc/aithorized/agent.json'])).toEqual({
      framework: 'claude-code',
      hostTimeoutSeconds: 600,
      configPath: '/etc/aithorized/agent.json'
    });
    expect(() => parseHookArgs(['claude-code', '--config'])).toThrow(/--config/);
  });

  it('a config file missing a field is refused', () => {
    expect(() => parseAgentConfigFile('{"agentKey":"a"}')).toThrow(/needs agentId/);
    expect(() => parseAgentConfigFile('nope')).toThrow(/not valid JSON/);
  });
});

describe('environment file from the dashboard', () => {
  it('parses KEY=value with quotes, comments and export', () => {
    expect(parseEnvFile("# c\nexport A=1\nB='x=y'\nC=\"z\"\n")).toEqual({ A: '1', B: 'x=y', C: 'z' });
  });
  it('builds the agent config and validates the pinned key', () => {
    expect(agentConfigFromEnvFile(ENV_FILE)).toMatchObject({ agentId: 'agt_1', tenantId: 'ten_1', policyKey: POLICY_KEY });
    expect(() => agentConfigFromEnvFile(ENV_FILE.replace(POLICY_KEY, '{"keyId":"k"}'))).toThrow(/AITHORIZED_POLICY_KEY/);
  });
});

describe('managed settings merge', () => {
  const linux = systemPaths('linux');
  const entries = {
    matcher: 'Bash|mcp__.*',
    hook: { type: 'command' as const, command: `"/usr/bin/node" "${linux.installRoot}/0.1.0/bin/hook.mjs" claude-code --timeout 600`, timeout: 600, onFailure: 'block' as const },
    deny: ourDenyRules(linux),
    managedHooksOnly: false
  };

  it('keeps what other administrators set, replaces an older aithorized hook, dedupes deny rules', () => {
    const existing = JSON.stringify({
      model: 'x',
      hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: '/opt/other.sh' }, { type: 'command', command: `node ${linux.installRoot}/0.0.9/bin/hook.mjs` }] }] },
      permissions: { deny: ['Read(./.env)', entries.deny[0]] }
    });
    const merged = JSON.parse(mergeManagedSettings(existing, entries, linux.installRoot));
    expect(merged.model).toBe('x');
    expect(merged.hooks.PreToolUse).toEqual([
      { matcher: 'Bash', hooks: [{ type: 'command', command: '/opt/other.sh' }] },
      { matcher: 'Bash|mcp__.*', hooks: [entries.hook] }
    ]);
    expect(merged.permissions.deny).toEqual(['Read(./.env)', ...entries.deny]);
    expect(merged.permissions.disableBypassPermissionsMode).toBe('disable');
    expect(merged.allowManagedHooksOnly).toBeUndefined();
    expect(entries.deny).toContain('Edit(//etc/claude-code/**)');
  });

  it('installs Edit rules only, and drops the Write twins an earlier version installed (Claude Code ignores them)', () => {
    expect(entries.deny.every((r) => r.startsWith('Edit('))).toBe(true);
    const legacy = entries.deny.map((r) => `Write(${r.slice(5)}`);
    const merged = mergeManagedSettings(JSON.stringify({ permissions: { deny: ['Write(./x)', ...legacy] } }), entries, linux.installRoot);
    expect(JSON.parse(merged).permissions.deny).toEqual(['Write(./x)', ...entries.deny]);
    const removed = JSON.parse(removeFromManagedSettings(JSON.stringify({ permissions: { deny: [...legacy, ...entries.deny] } }), linux.installRoot, entries.deny));
    expect(removed.permissions?.deny).toBeUndefined();
  });

  it('refuses to touch an unparseable managed file (Claude Code would not start)', () => {
    expect(() => mergeManagedSettings('{ broken', entries, linux.installRoot)).toThrow(/not valid JSON/);
  });

  it('uninstall removes only what aithorized added', () => {
    const merged = mergeManagedSettings(JSON.stringify({ permissions: { deny: ['Read(./.env)'] } }), entries, linux.installRoot);
    expect(JSON.parse(removeFromManagedSettings(merged, linux.installRoot, entries.deny))).toEqual({
      permissions: { deny: ['Read(./.env)'], disableBypassPermissionsMode: 'disable' }
    });
  });
});

describe('who can write what', () => {
  it('POSIX owner, group and other bits', () => {
    expect(writableBy({ uid: 1000, gid: 1000, mode: 0o755 }, AGENT)).toBe(true);
    expect(writableBy({ uid: 0, gid: 1000, mode: 0o775 }, AGENT)).toBe(true);
    expect(writableBy({ uid: 0, gid: 0, mode: 0o777 }, AGENT)).toBe(true);
    expect(writableBy({ uid: 0, gid: 0, mode: 0o755 }, AGENT)).toBe(false);
    expect(writableBy({ uid: 0, gid: 80, mode: 0o775 }, { ...AGENT, gids: [1000, 80] })).toBe(true); // macOS admin group
  });

  it('checks every directory above a path', () => {
    expect(writableInChain(['/home/agent/.nvm/bin/node'], AGENT, probe(['/home/agent']))).toEqual(['/home/agent']);
    expect(writableInChain(['/usr/bin/node'], AGENT, probe())).toEqual([]);
  });
});

describe('install --system', () => {
  let root: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'aithorized-sys-'));
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  const opts = (over: Partial<Parameters<typeof installSystem>[0]> = {}) => ({
    platform: 'linux' as const,
    user: AGENT,
    nodePath: '/usr/bin/node',
    packageDir: PKG,
    version: '0.1.0',
    timeoutSeconds: 600,
    profile: 'balanced' as const,
    managedHooksOnly: false,
    agentConfig: agentConfigFromEnvFile(ENV_FILE),
    root,
    ...over
  });
  const deps = (fs = probe()) => ({ fs, isRoot: true, log: () => {}, now: () => 1 });

  it('writes the hook, its config and the managed settings, wired together', () => {
    const r = installSystem(opts(), deps());
    const p = systemPaths('linux');
    const managed = JSON.parse(readFileSync(join(root, p.managedSettings), 'utf8'));
    const [hook] = aithorizedHooksIn(JSON.stringify(managed), (c) => c.includes(p.installRoot));
    expect(hook).toEqual({ type: 'command', command: r.command, timeout: 600, onFailure: 'block' });
    expect(parseHookCommand(r.command)).toEqual({ node: '/usr/bin/node', hookBin: `${p.installRoot}/0.1.0/bin/hook.mjs`, timeout: 600, config: p.configFile });
    expect(existsSync(join(root, p.installRoot, '0.1.0', 'bin', 'hook.mjs'))).toBe(true);
    expect(existsSync(join(root, p.installRoot, '0.1.0', 'dist', 'hook.mjs'))).toBe(true);
    expect(parseAgentConfigFile(readFileSync(join(root, p.configFile), 'utf8')).agentId).toBe('agt_1');
  });

  it('keeps a backup of an existing managed file, and uninstall restores it to what it was', () => {
    const p = systemPaths('linux');
    mkdirSync(join(root, posix.dirname(p.managedSettings)), { recursive: true });
    writeFileSync(join(root, p.managedSettings), JSON.stringify({ model: 'x' }));
    installSystem(opts(), deps());
    expect(existsSync(join(root, `${p.managedSettings}.bak-1`))).toBe(true);
    uninstallSystem({ platform: 'linux', root }, { isRoot: true, log: () => {}, now: () => 2 });
    expect(JSON.parse(readFileSync(join(root, p.managedSettings), 'utf8'))).toEqual({ model: 'x', permissions: { disableBypassPermissionsMode: 'disable' } });
    expect(existsSync(join(root, p.installRoot))).toBe(false);
    expect(existsSync(join(root, p.configFile))).toBe(false);
  });

  it('refuses: not root, a node the agent can replace, root as the agent user, a relative node', () => {
    expect(() => installSystem(opts(), { ...deps(), isRoot: false })).toThrow(/run it as root/);
    expect(() => installSystem(opts({ nodePath: '/home/agent/.nvm/bin/node' }), deps(probe(['/home/agent'])))).toThrow(/agent can write \/home\/agent/);
    expect(() => installSystem(opts({ user: { name: 'root', uid: 0, gids: [0] } }), deps())).toThrow(/not root/);
    expect(() => installSystem(opts({ nodePath: 'node' }), deps())).toThrow(/absolute/);
    expect(() => installSystem(opts({ platform: 'win32' }), deps())).toThrow(/not supported on win32/);
  });

  it('refuses when the agent user can write a directory the managed settings live in (macOS admin group)', () => {
    const fs: FsProbe = { ...probe(), stat: (p) => (p === '/Library/Application Support' ? { uid: 0, gid: 80, mode: 0o40775 } : { uid: 0, gid: 0, mode: 0o40755 }) };
    expect(() => installSystem(opts({ platform: 'darwin', user: { ...AGENT, gids: [20, 80] } }), deps(fs))).toThrow(/Application Support.*non-admin/);
  });
});

describe('doctor', () => {
  const p = systemPaths('linux');
  const command = `"/usr/bin/node" "${p.installRoot}/0.1.0/bin/hook.mjs" claude-code --timeout 600 --config "${p.configFile}"`;
  const managed = (hook: Record<string, unknown> = {}) =>
    JSON.stringify({
      hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command, timeout: 600, onFailure: 'block', ...hook }] }] },
      permissions: { disableBypassPermissionsMode: 'disable' }
    });
  const files = (over: Record<string, string> = {}): Record<string, string> => ({
    [p.managedSettings]: managed(),
    [p.configFile]: JSON.stringify(agentConfigFromEnvFile(ENV_FILE)),
    '/usr/bin/node': '',
    [`${p.installRoot}/0.1.0/bin/hook.mjs`]: '',
    ...over
  });
  const deps = (over: Partial<DoctorDeps> = {}, fileSet = files()): DoctorDeps => ({
    platform: 'linux',
    uid: 1000,
    home: '/home/agent',
    cwd: '/home/agent/project',
    readFile: (path) => fileSet[path],
    exists: (path) => path in fileSet || ['/', '/usr', '/usr/bin', '/etc', '/etc/claude-code', '/etc/aithorized', '/usr/local', '/usr/local/lib'].includes(path) || path.startsWith(p.installRoot),
    canWrite: () => false,
    sudoWithoutPassword: () => false,
    ...over
  });
  const fails = async (d: DoctorDeps) => (await runDoctor(d)).filter((c) => c.status === 'FAIL').map((c) => c.message);

  it('a sound install passes', async () => {
    expect(await fails(deps())).toEqual([]);
  });

  it('fails when the agent user can write the config, the hook or a directory above them', async () => {
    const f = await fails(deps({ canWrite: (path) => path === '/etc/aithorized' }));
    expect(f.join()).toMatch(/can write \/etc\/aithorized/);
  });

  it('fails without onFailure block, with a timeout mismatch, or with passwordless sudo', async () => {
    expect((await fails(deps({}, files({ [p.managedSettings]: managed({ onFailure: undefined }) })))).join()).toMatch(/onFailure/);
    expect((await fails(deps({}, files({ [p.managedSettings]: managed({ timeout: 300 }) })))).join()).toMatch(/does not match/);
    expect((await fails(deps({ sudoWithoutPassword: () => true }))).join()).toMatch(/sudo without a password/);
  });

  it('fails when nothing is installed, and warns about a leftover project hook', async () => {
    expect((await fails(deps({}, {}))).join()).toMatch(/no managed settings/);
    const leftover = JSON.stringify({ hooks: { PreToolUse: [{ hooks: [{ type: 'command', command: 'npx --no-install aithorized-hook claude-code' }] }] } });
    const checks = await runDoctor(deps({}, files({ '/home/agent/project/.claude/settings.json': leftover })));
    expect(checks.some((c) => c.status === 'WARN' && /asks twice/.test(c.message))).toBe(true);
  });
});

describe('install --system with a config managed elsewhere (a Docker secret)', () => {
  it('points the hook at it, writes no config file, and denies edits to its directory', () => {
    const root = mkdtempSync(join(tmpdir(), 'aithorized-sys-ext-'));
    try {
      const r = installSystem(
        {
          platform: 'linux',
          user: AGENT,
          nodePath: '/usr/bin/node',
          packageDir: PKG,
          version: '0.1.0',
          timeoutSeconds: 600,
          profile: 'balanced',
          managedHooksOnly: false,
          agentConfig: { path: '/run/secrets/aithorized_agent' },
          root
        },
        { fs: probe(), isRoot: true, log: () => {}, now: () => 1 }
      );
      expect(parseHookCommand(r.command).config).toBe('/run/secrets/aithorized_agent');
      expect(existsSync(join(root, systemPaths('linux').configFile))).toBe(false);
      expect(JSON.parse(r.managedSettings).permissions.deny).toContain('Edit(//run/secrets/**)');
      expect(() =>
        installSystem(
          { platform: 'linux', user: AGENT, nodePath: '/usr/bin/node', packageDir: PKG, version: '0.1.0', timeoutSeconds: 600, profile: 'balanced', managedHooksOnly: false, agentConfig: { path: 'relative' }, root },
          { fs: probe(), isRoot: true, log: () => {}, now: () => 1 }
        )
      ).toThrow(/absolute/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('doctor and the Claude Code version', () => {
  it('compares versions', async () => {
    const { versionAtLeast, MIN_CLAUDE_CODE } = await import('../src/admin/doctor.js');
    expect(versionAtLeast('2.1.332 (Claude Code)', MIN_CLAUDE_CODE)).toBe(true);
    expect(versionAtLeast('2.1.295', MIN_CLAUDE_CODE)).toBe(true);
    expect(versionAtLeast('2.1.294', MIN_CLAUDE_CODE)).toBe(false);
    expect(versionAtLeast('1.9.999', MIN_CLAUDE_CODE)).toBe(false);
    expect(versionAtLeast('unknown', MIN_CLAUDE_CODE)).toBeUndefined();
  });
});

describe('doctor with Claude Code present', () => {
  it('fails on a Claude Code that ignores onFailure, passes on a recent one', async () => {
    const p = systemPaths('linux');
    const command = `"/usr/bin/node" "${p.installRoot}/0.1.0/bin/hook.mjs" claude-code --timeout 600 --config "${p.configFile}"`;
    const files: Record<string, string> = {
      [p.managedSettings]: JSON.stringify({ hooks: { PreToolUse: [{ hooks: [{ type: 'command', command, timeout: 600, onFailure: 'block' }] }] }, permissions: { disableBypassPermissionsMode: 'disable' } }),
      [p.configFile]: JSON.stringify(agentConfigFromEnvFile(ENV_FILE)),
      '/usr/bin/node': '',
      [`${p.installRoot}/0.1.0/bin/hook.mjs`]: ''
    };
    const base: DoctorDeps = { platform: 'linux', uid: 1000, home: '/h', cwd: '/w', readFile: (f) => files[f], exists: (f) => f in files || f === '/', canWrite: () => false, sudoWithoutPassword: () => false };
    const old = await runDoctor({ ...base, claudeVersion: () => '2.1.200 (Claude Code)\n' });
    expect(old.some((c) => c.status === 'FAIL' && /ignores onFailure/.test(c.message))).toBe(true);
    const recent = await runDoctor({ ...base, claudeVersion: () => '2.1.332 (Claude Code)\n' });
    expect(recent.filter((c) => c.status === 'FAIL')).toEqual([]);
  });
});

describe('install --hermes and doctor --hermes', () => {
  it('ensures hook_callback_timeout in config.yaml without duplicating keys', async () => {
    const { ensureHermesTimeout, hasHermesTimeout } = await import('../src/admin/install-hermes.js');
    expect(hasHermesTimeout('plugins:\n  hook_callback_timeout: 600\n')).toBe(true);
    expect(hasHermesTimeout('plugins:\n  hook_callback_timeout: 30\n')).toBe(false);
    expect(ensureHermesTimeout('')).toEqual({ updated: 'plugins:\n  hook_callback_timeout: 600\n', changed: true });
    expect(ensureHermesTimeout('plugins:\n  other: 1\n')).toEqual({
      updated: 'plugins:\n  hook_callback_timeout: 600\n  other: 1\n',
      changed: true
    });
    expect(ensureHermesTimeout('plugins:\n  hook_callback_timeout: 30\n')).toEqual({
      updated: 'plugins:\n  hook_callback_timeout: 600\n',
      changed: true
    });
    expect(ensureHermesTimeout('plugins:\n  hook_callback_timeout: 600\n').changed).toBe(false);
  });

  it('installs plugin, updates config.yaml, validates env-file, writes systemd drop-ins, and passes doctor --hermes', async () => {
    const { installHermes } = await import('../src/admin/install-hermes.js');
    const { runHermesDoctor } = await import('../src/admin/doctor-hermes.js');
    const homeDir = mkdtempSync(join(tmpdir(), 'az-hermes-home-'));
    try {
      const srcEnv = join(homeDir, 'tmp-agent.env');
      writeFileSync(srcEnv, ENV_FILE);
      const hermesDir = join(homeDir, '.hermes');
      mkdirSync(hermesDir, { recursive: true });
      writeFileSync(join(hermesDir, 'config.yaml'), 'plugins:\n  hook_callback_timeout: 30\n');

      const lines: string[] = [];
      const res = installHermes(
        { packageDir: PKG, homeDir, envFile: srcEnv, systemd: true },
        (l) => lines.push(l)
      );
      expect(res.timeoutChanged).toBe(true);
      expect(readFileSync(join(hermesDir, 'config.yaml'), 'utf8')).toContain('hook_callback_timeout: 600');
      expect(existsSync(join(hermesDir, 'plugins', 'aithorized', '__init__.py'))).toBe(true);
      expect(existsSync(join(hermesDir, 'plugins', 'aithorized', 'plugin.yaml'))).toBe(true);
      expect(existsSync(join(homeDir, '.config', 'aithorized', 'agent.env'))).toBe(true);
      expect(res.systemdDropIns).toHaveLength(2);
      expect(readFileSync(res.systemdDropIns[0]!, 'utf8')).toContain('EnvironmentFile=%h/.config/aithorized/agent.env');

      const checks = await runHermesDoctor(
        {
          platform: 'linux',
          home: homeDir,
          readFile: (p) => (existsSync(p) ? readFileSync(p, 'utf8') : undefined),
          exists: (p) => existsSync(p),
          fileMode: () => 0o600,
          findHookBinary: () => '/usr/local/bin/aithorized-hook',
          fetchOk: async () => true
        },
        { online: true }
      );
      expect(checks.filter((c) => c.status === 'FAIL')).toEqual([]);
      expect(checks.some((c) => c.status === 'PASS' && /API reachable/.test(c.message))).toBe(true);
    } finally {
      rmSync(homeDir, { recursive: true, force: true });
    }
  });
});
