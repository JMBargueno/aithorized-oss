import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

/**
 * Claude Code blocks a tool call only on exit code 2 (or an explicit deny); any other failure lets it run.
 * These run the real bin shim, as Claude Code does, and check that failures outside the decision block.
 */
const BIN = fileURLToPath(new URL('../bin/hook.js', import.meta.url));
const PAYLOAD = JSON.stringify({ session_id: 'ses_1', hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'echo hi' } });

function run(args: string[], env: Record<string, string>, stdin = PAYLOAD) {
  const base = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('AITHORIZED_')));
  const res = spawnSync(process.execPath, [BIN, ...args], { input: stdin, env: { ...base, ...env }, encoding: 'utf8', timeout: 30000 });
  return { code: res.status, stdout: res.stdout, stderr: res.stderr };
}

const AGENT = { AITHORIZED_AGENT_KEY: 'ak_test', AITHORIZED_AGENT_ID: 'agt_test', AITHORIZED_TENANT_ID: 'ten_test', AITHORIZED_BASE_URL: 'http://127.0.0.1:9/v1' };

describe('aithorized-hook fails closed', () => {
  it('blocks (exit 2) when the agent environment is missing', () => {
    const r = run(['claude-code'], {});
    expect(r.code).toBe(2);
    expect(r.stderr).toMatch(/AITHORIZED_AGENT_KEY is required/);
    expect(r.stdout).not.toMatch(/"allow"/);
  });

  it('blocks (exit 2) on an unreadable payload', () => {
    const r = run(['claude-code'], AGENT, 'not json');
    expect(r.code).toBe(2);
    expect(r.stderr).toMatch(/It was not executed/);
  });

  it('blocks (exit 2) on an unsupported framework', () => {
    const r = run(['cursor'], AGENT);
    expect(r.code).toBe(2);
    expect(r.stderr).toMatch(/unsupported hook framework/);
  });
});
