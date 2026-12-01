import { denyReasonFor, type GuardOutcome } from '@aithorized/sdk';

/**
 * Claude Code `PreToolUse` hook output (docs/03 section 6). The hook signals
 * allow/deny via `hookSpecificOutput.permissionDecision`; a human rejection
 * is a `deny` with `permissionDecisionReason` carrying the feedback, and a
 * modified approval is an `allow` with `updatedInput` replacing the tool input.
 */

export type PermissionDecision = 'allow' | 'deny';

export interface HookSpecificOutput {
  hookEventName: 'PreToolUse';
  permissionDecision: PermissionDecision;
  /** Present on `deny`. */
  permissionDecisionReason?: string;
  /** Present on `allow` for a modified approval: replaces the tool input. */
  updatedInput?: unknown;
}

export interface HookOutput {
  hookSpecificOutput: HookSpecificOutput;
}

/** Build the allow decision for an outcome that may proceed. */
export function allowOutput(outcome: GuardOutcome): HookOutput {
  const specific: HookSpecificOutput = {
    hookEventName: 'PreToolUse',
    permissionDecision: 'allow'
  };
  if (outcome.decision === 'MODIFIED_APPROVED') specific.updatedInput = outcome.finalArgs;
  return { hookSpecificOutput: specific };
}

/** Build a fail-closed deny decision from an error. */
export function denyOutput(err: unknown): HookOutput {
  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'deny',
      permissionDecisionReason: denyReasonFor(err, { waitTooLongHint: ' (Hook: pass --timeout <seconds> matching its timeout.)' })
    }
  };
}
