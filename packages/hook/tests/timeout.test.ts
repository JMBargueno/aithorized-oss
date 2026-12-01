import { AithorizedWaitTooLongError } from '@aithorized/sdk';
import { describe, expect, it } from 'vitest';
import { DEFAULT_HOST_TIMEOUT_SECONDS, maxWaitMsFor, parseHookArgs } from '../src/cli.js';
import { denyOutput } from '../src/index.js';

/** docs/05 T-33: the hook decides before its host's timeout, given as --timeout. */
describe('hook --timeout', () => {
  it('defaults to 60 s, the safe side, and accepts --timeout N and --timeout=N', () => {
    expect(parseHookArgs(['claude-code'])).toEqual({ framework: 'claude-code', hostTimeoutSeconds: DEFAULT_HOST_TIMEOUT_SECONDS });
    expect(parseHookArgs(['claude-code', '--timeout', '600']).hostTimeoutSeconds).toBe(600);
    expect(parseHookArgs(['generic', '--timeout=330']).hostTimeoutSeconds).toBe(330);
    expect(parseHookArgs([]).framework).toBe('claude-code');
  });

  it('refuses a missing, out-of-range or unknown argument (exit 2 at the CLI)', () => {
    expect(() => parseHookArgs(['claude-code', '--timeout'])).toThrow(/--timeout/);
    expect(() => parseHookArgs(['claude-code', '--timeout', 'soon'])).toThrow(/--timeout/);
    expect(() => parseHookArgs(['claude-code', '--timeout', '1'])).toThrow(/--timeout/);
    expect(() => parseHookArgs(['claude-code', '--verbose'])).toThrow(/unknown argument/);
  });

  it('waits at most the host timeout minus 10 s (or half of a very short one)', () => {
    expect(maxWaitMsFor(600)).toBe(590_000);
    expect(maxWaitMsFor(60)).toBe(50_000);
    expect(maxWaitMsFor(10)).toBe(5_000);
  });

  it('a policy wait longer than that is denied with a reason that says how to fix it', () => {
    const reason = denyOutput(new AithorizedWaitTooLongError('Bash', 300, 50_000)).hookSpecificOutput.permissionDecisionReason;
    expect(reason).toMatch(/waits up to 300 s.*--timeout/);
  });
});
