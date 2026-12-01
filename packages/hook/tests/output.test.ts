import { describe, expect, it } from 'vitest';
import {
  AithorizedCircuitBrokenError,
  AithorizedDeniedError,
  AithorizedExpiredError,
  AithorizedKillSwitchError,
  AithorizedRejectedError
} from '@aithorized/sdk';
import { allowOutput, denyOutput } from '../src/index.js';

describe('allowOutput', () => {
  it('returns allow with no updatedInput for an unmodified approval', () => {
    const out = allowOutput({ decision: 'APPROVED', finalArgs: { a: 1 }, requestId: 'req_1' });
    expect(out.hookSpecificOutput.permissionDecision).toBe('allow');
    expect(out.hookSpecificOutput.updatedInput).toBeUndefined();
    expect(out.hookSpecificOutput.hookEventName).toBe('PreToolUse');
  });

  it('returns allow with updatedInput for a modified approval', () => {
    const out = allowOutput({
      decision: 'MODIFIED_APPROVED',
      finalArgs: { chargeId: 'c', amount: 20000 },
      modifiedPaths: ['/amount']
    });
    expect(out.hookSpecificOutput.permissionDecision).toBe('allow');
    expect(out.hookSpecificOutput.updatedInput).toEqual({ chargeId: 'c', amount: 20000 });
  });
});

describe('denyOutput', () => {
  it('carries the human feedback on rejection', () => {
    const out = denyOutput(new AithorizedRejectedError('sql.execute', 'Take a backup first.'));
    expect(out.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(out.hookSpecificOutput.permissionDecisionReason).toContain('Take a backup first.');
  });

  it.each([
    [new AithorizedExpiredError('stripe.refund'), /within the time limit/],
    [new AithorizedCircuitBrokenError('stripe.refund'), /frozen/],
    [new AithorizedKillSwitchError('stripe.refund'), /kill switch/],
    [new AithorizedDeniedError('dangerous.op', 'deny-rule'), /blocked by policy/]
  ])('maps %s to a fixed deny reason', (err, pattern) => {
    const out = denyOutput(err);
    expect(out.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(out.hookSpecificOutput.permissionDecisionReason).toMatch(pattern);
  });

  it('falls back to a generic fail-closed reason for unknown errors', () => {
    const out = denyOutput(new Error('boom'));
    expect(out.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(out.hookSpecificOutput.permissionDecisionReason).toContain('boom');
  });

  it('includes permission hint details on expired errors', () => {
    const err = new AithorizedExpiredError('terminal', 'req_9', {
      reason: 'DEFAULT',
      riskLevel: 'HIGH',
      argKeys: ['command']
    });
    const out = denyOutput(err);
    expect(out.hookSpecificOutput.permissionDecisionReason).toContain('within the time limit');
    expect(out.hookSpecificOutput.permissionDecisionReason).toContain('Tool `terminal` (args: command)');
    expect(out.hookSpecificOutput.permissionDecisionReason).toContain('defaults.unmatched');
    expect(out.hookSpecificOutput.permissionDecisionReason).toContain('{"tool":"terminal","args":{"command":{"regex":"..."}}}');
  });
});
