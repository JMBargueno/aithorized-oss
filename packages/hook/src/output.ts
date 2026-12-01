import {
  AithorizedCircuitBrokenError,
  AithorizedDeniedError,
  AithorizedExpiredError,
  AithorizedKillSwitchError,
  AithorizedRejectedError,
  AithorizedVerificationError,
  AithorizedWaitTooLongError,
  type GuardOutcome
} from '@aithorized/sdk';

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
      permissionDecisionReason: reasonFor(err)
    }
  };
}

/** The fixed, human-readable deny reasons (docs/03 section 6). */
function reasonFor(err: unknown): string {
  if (err instanceof AithorizedRejectedError) {
    return `[aithorized] Rejected by human reviewer. Feedback: ${err.feedback}. Do not retry the same action unchanged.`;
  }
  if (err instanceof AithorizedExpiredError) {
    return 'No human approval was received within the time limit. The action was not executed.';
  }
  if (err instanceof AithorizedCircuitBrokenError) {
    return 'This agent has been frozen by the aithorized circuit breaker. Stop and wait for a human.';
  }
  if (err instanceof AithorizedKillSwitchError) {
    return 'The kill switch is active. All protected actions are blocked. Stop and wait for a human.';
  }
  if (err instanceof AithorizedDeniedError) {
    return `[aithorized] The action \`${err.action}\` is blocked by policy. It was not executed.`;
  }
  if (err instanceof AithorizedVerificationError) {
    return `[aithorized] The approval decision for \`${err.action}\` failed verification (${err.check}). The action was not executed.`;
  }
  if (err instanceof AithorizedWaitTooLongError) {
    // For the human who reads it: the fix is the hook's --timeout (matching its timeout) or a shorter ttlSeconds.
    return `${err.message} (Hook: pass --timeout <seconds> matching its timeout.)`;
  }
  return `[aithorized] The action could not be approved (${err instanceof Error ? err.message : String(err)}). It was not executed.`;
}
