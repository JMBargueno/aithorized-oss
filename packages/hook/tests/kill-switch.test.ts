import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

/**
 * docs/05 T-30: the local kill-switch of spec 005 no longer pauses the hook. A `.aithorized.json` with
 * `"enabled": false` (here or in a parent folder) or `AITHORIZED_ENABLED=false` only earns a notice; the guard
 * still runs, so with no agent config the call is still blocked (exit 2). Runs the real bin, as Claude Code does.
 */
const BIN = fileURLToPath(new URL('../bin/hook.js', import.meta.url));
const PAYLOAD = JSON.stringify({ session_id: 'ses_1', hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'echo hi' } });

describe('aithorized-hook ignores the local kill-switch (T-30)', () => {
  let project: string;
  beforeEach(() => {
    project = mkdtempSync(join(tmpdir(), 'aithorized-hook-ks-'));
  });
  afterEach(() => rmSync(project, { recursive: true, force: true }));

  function run(env: Record<string, string>, cwd = project) {
    const base = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('AITHORIZED_')));
    const res = spawnSync(process.execPath, [BIN, 'claude-code'], { input: PAYLOAD, cwd, env: { ...base, ...env }, encoding: 'utf8', timeout: 30000 });
    return { code: res.status, stdout: res.stdout, stderr: res.stderr };
  }

  it('"enabled": false in the project: still guarded (blocks), with a notice', () => {
    writeFileSync(join(project, '.aithorized.json'), JSON.stringify({ enabled: false, profile: 'balanced' }));
    const r = run({});
    expect(r.code).toBe(2);
    expect(r.stderr).toMatch(/is ignored/);
    expect(r.stderr).toMatch(/AITHORIZED_AGENT_KEY is required/);
  });

  it('"enabled": false in a folder above the project: still guarded', () => {
    writeFileSync(join(project, '.aithorized.json'), JSON.stringify({ enabled: false }));
    const nested = join(project, 'app');
    mkdirSync(nested);
    const r = run({}, nested);
    expect(r.code).toBe(2);
    expect(r.stderr).toMatch(/is ignored/);
  });

  it('AITHORIZED_ENABLED=false: still guarded, with a notice', () => {
    const r = run({ AITHORIZED_ENABLED: 'false' });
    expect(r.code).toBe(2);
    expect(r.stderr).toMatch(/AITHORIZED_ENABLED=false is ignored/);
  });

  it('no file: guarded, no notice', () => {
    const r = run({});
    expect(r.code).toBe(2);
    expect(r.stderr).not.toMatch(/is ignored/);
  });
});
