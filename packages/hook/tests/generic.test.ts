import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { AithorizedRejectedError, type GuardOutcome } from '@aithorized/sdk';
import { describe, expect, it } from 'vitest';
import { parseGenericPayload, runGeneric, type Guard } from '../src/index.js';

/** `aithorized-hook generic`: the neutral protocol the Hermes Agent plugin speaks. */
const guardReturning = (outcome: Partial<GuardOutcome>): Guard => ({
  guard: async (_a, args) => ({ decision: 'ALLOW', finalArgs: args, ...outcome }) as GuardOutcome
});
const payload = { tool_name: 'terminal', args: { command: 'ls' } };

describe('runGeneric', () => {
  it('maps every outcome to one decision', async () => {
    expect(await runGeneric(payload, { guard: guardReturning({ decision: 'APPROVED' }) })).toEqual({ decision: 'allow' });
    expect(await runGeneric(payload, { guard: guardReturning({ decision: 'MODIFIED_APPROVED', finalArgs: { command: 'ls -la' } }) })).toEqual({
      decision: 'modify',
      args: { command: 'ls -la' }
    });
    expect(await runGeneric(payload, { guard: guardReturning({ decision: 'PAUSED' }) })).toEqual({ decision: 'none' });
  });

  it('denies, with the reviewer feedback, on a rejection or any error', async () => {
    const rejected = await runGeneric(payload, { guard: { guard: async () => Promise.reject(new AithorizedRejectedError('req_1', 'not today')) } });
    expect(rejected).toMatchObject({ decision: 'deny', reason: expect.stringMatching(/not today/) });
    const failed = await runGeneric(payload, { guard: { guard: async () => Promise.reject(new Error('boom')) } });
    expect(failed.decision).toBe('deny');
  });
});

describe('parseGenericPayload', () => {
  it('accepts args or tool_input, and refuses malformed payloads', () => {
    expect(parseGenericPayload(JSON.stringify({ tool_name: 't', tool_input: { a: 1 } })).args).toEqual({ a: 1 });
    expect(() => parseGenericPayload('{}')).toThrow(/tool_name/);
    expect(() => parseGenericPayload('[]')).toThrow(/object/);
    expect(() => parseGenericPayload(JSON.stringify({ tool_name: 't', args: [1] }))).toThrow(/args/);
  });
});

describe('aithorized-hook generic (real bin)', () => {
  const BIN = fileURLToPath(new URL('../bin/hook.js', import.meta.url));
  const run = (input: string) => {
    const base = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('AITHORIZED_')));
    return spawnSync(process.execPath, [BIN, 'generic'], { input, env: base, encoding: 'utf8', timeout: 30000 });
  };

  it('a hook failure (no agent config) is exit 2, never a decision on stdout', () => {
    const r = run(JSON.stringify(payload));
    expect(r.status).toBe(2);
    expect(r.stdout).toBe('');
    expect(r.stderr).toMatch(/AITHORIZED_AGENT_KEY is required/);
  });
});
