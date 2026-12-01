import { describe, expect, it } from 'vitest';
import {
  AithorizedDeniedError,
  AithorizedExpiredError,
  AithorizedRejectedError
} from '@aithorized/sdk';
import { runHook, type Guard, type ToolGuardOptions } from '../src/index.js';
import type { ClaudePreToolUsePayload } from '../src/index.js';

const payload = (tool_name: string, tool_input?: Record<string, unknown>): ClaudePreToolUsePayload => ({
  tool_name,
  ...(tool_input ? { tool_input } : {})
});

describe('runHook', () => {
  it('paused (a human-signed pause, docs/05 T-30): no decision, so Claude Code applies its own rules', async () => {
    const guard: Guard = { guard: async (_a, args) => ({ decision: 'PAUSED', finalArgs: args, pausedUntil: '2026-12-01T00:00:00Z' }) };
    const { output, exitCode } = await runHook(payload('Bash', { command: 'ls' }), { guard });
    expect(exitCode).toBe(0);
    expect(output).toEqual({});
  });

  it('approve: returns allow, no updatedInput', async () => {
    const guard: Guard = { guard: async (_a, args) => ({ decision: 'APPROVED', finalArgs: args, requestId: 'req_1' }) };
    const { output, exitCode } = await runHook(payload('sql.execute', { q: 'DELETE FROM t' }), { guard });
    expect(exitCode).toBe(0);
    expect(output.hookSpecificOutput.permissionDecision).toBe('allow');
    expect(output.hookSpecificOutput.updatedInput).toBeUndefined();
  });

  it('modified: returns allow with updatedInput set to the final args', async () => {
    const guard: Guard = {
      guard: async () => ({
        decision: 'MODIFIED_APPROVED',
        finalArgs: { chargeId: 'c', amount: 20000 },
        modifiedPaths: ['/amount'],
        requestId: 'req_2'
      })
    };
    const { output } = await runHook(payload('stripe.refund', { chargeId: 'c', amount: 45000 }), { guard });
    expect(output.hookSpecificOutput.permissionDecision).toBe('allow');
    expect(output.hookSpecificOutput.updatedInput).toEqual({ chargeId: 'c', amount: 20000 });
  });

  it('reject: returns deny with the feedback in the reason', async () => {
    const guard: Guard = {
      guard: async () => {
        throw new AithorizedRejectedError('sql.execute', 'Take a backup first.');
      }
    };
    const { output } = await runHook(payload('sql.execute', { q: 'x' }), { guard });
    expect(output.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(output.hookSpecificOutput.permissionDecisionReason).toContain('Take a backup first.');
  });

  it('expired: returns deny with the fixed message', async () => {
    const guard: Guard = {
      guard: async () => {
        throw new AithorizedExpiredError('stripe.refund', 'req_4');
      }
    };
    const { output } = await runHook(payload('stripe.refund', { chargeId: 'c' }), { guard });
    expect(output.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(output.hookSpecificOutput.permissionDecisionReason).toContain('time limit');
  });

  it('local deny: returns deny without executing', async () => {
    const guard: Guard = {
      guard: async () => {
        throw new AithorizedDeniedError('dangerous.op', 'deny-rule');
      }
    };
    const { output } = await runHook(payload('dangerous.op'), { guard });
    expect(output.hookSpecificOutput.permissionDecision).toBe('deny');
  });

  it('policy allow: returns allow so the tool proceeds', async () => {
    const guard: Guard = { guard: async (_a, args) => ({ decision: 'ALLOW', finalArgs: args }) };
    const { output } = await runHook(payload('safe.op', { x: 1 }), { guard });
    expect(output.hookSpecificOutput.permissionDecision).toBe('allow');
    expect(output.hookSpecificOutput.updatedInput).toBeUndefined();
  });

  it('passes per-tool editableFields to the guard', async () => {
    let seen: unknown;
    const guard: Guard = {
      guard: async (_a, _args, options) => {
        seen = options;
        return { decision: 'APPROVED', finalArgs: _args };
      }
    };
    const tools: Record<string, ToolGuardOptions> = {
      'stripe.refund': { editableFields: [{ path: '/amount', type: 'integer', max: 45000 }] }
    };
    await runHook(payload('stripe.refund', { chargeId: 'c', amount: 45000 }), { guard, tools });
    expect(seen).toMatchObject({ editableFields: [{ path: '/amount', type: 'integer', max: 45000 }] });
  });
});
