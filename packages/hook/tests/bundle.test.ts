import { cpSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

/**
 * The hook ships as one bundled file (scripts/build.mjs): nothing at run time comes from src/ or node_modules,
 * which an agent with file access could edit (docs/05-threat-model.md, T-26). These copy bin/ and dist/ alone
 * to an empty folder and run them there.
 */
const PKG = fileURLToPath(new URL('..', import.meta.url));
const PAYLOAD = JSON.stringify({ session_id: 'ses_1', hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'echo hi' } });

describe('bundled hook', () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'aithorized-hook-bundle-'));
    mkdirSync(join(dir, 'bin'));
    cpSync(join(PKG, 'bin', 'hook.js'), join(dir, 'bin', 'hook.js'));
    // ESM needs "type": "module" to load bin/hook.js's dynamic import from a folder without package.json.
    cpSync(join(PKG, 'package.json'), join(dir, 'package.json'));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  const run = () => {
    const base = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('AITHORIZED_')));
    return spawnSync(process.execPath, [join(dir, 'bin', 'hook.js'), 'claude-code'], { input: PAYLOAD, cwd: dir, env: base, encoding: 'utf8', timeout: 30000 });
  };

  it('runs with no node_modules or src next to it (and still fails closed)', () => {
    cpSync(join(PKG, 'dist'), join(dir, 'dist'), { recursive: true });
    const r = run();
    expect(r.stderr).toMatch(/AITHORIZED_AGENT_KEY is required/);
    expect(r.status).toBe(2);
  });

  it('blocks (exit 2) when the bundle is missing', () => {
    const r = run();
    expect(r.stderr).toMatch(/could not start/);
    expect(r.status).toBe(2);
  });
});
