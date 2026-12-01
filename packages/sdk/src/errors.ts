/**
 * SDK error types.
 *
 * Every error here is fail-closed: throwing it means the protected
 * action must NOT execute. Framework adapters map these to tool results
 * that name the human input clearly (docs/03 section 6).
 */

export class AithorizedError extends Error {
  readonly code: string;
  readonly requestId?: string;

  constructor(code: string, message: string, requestId?: string) {
    super(message);
    this.name = new.target.name;
    this.code = code;
    if (requestId) this.requestId = requestId;
  }
}

/** A human reviewer rejected the action, with optional feedback. */
export class AithorizedRejectedError extends AithorizedError {
  readonly action: string;
  readonly feedback: string;

  constructor(action: string, feedback: string, requestId?: string) {
    super('REJECTED', rejectedMessage(action, feedback), requestId);
    this.action = action;
    this.feedback = feedback;
  }
}

/** Policy context attached to fail-closed errors so agents and humans know what permission is needed. */
export interface PermissionHint {
  /** Why the call was gated: 'APPROVAL_RULE', 'DEFAULT', 'DENY_RULE', etc. */
  reason?: string;
  /** Matched policy rule ID, if any. */
  ruleId?: string;
  /** Evaluated risk level ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'). */
  riskLevel?: string;
  /** First-level payload argument keys present on the call (key names only, never raw values). */
  argKeys?: string[];
  /** Whether the effective policy was degraded (missing, invalid, or stale bundle). */
  degraded?: boolean;
}

/** The local deadline fired before a resolution arrived. */
export class AithorizedExpiredError extends AithorizedError {
  readonly action: string;
  readonly permissionHint?: PermissionHint;

  constructor(action: string, requestId?: string, permissionHint?: PermissionHint) {
    super('EXPIRED', expiredMessage(action, permissionHint), requestId);
    this.action = action;
    if (permissionHint) this.permissionHint = permissionHint;
  }
}

/** The agent was frozen by the circuit breaker. */
export class AithorizedCircuitBrokenError extends AithorizedError {
  readonly action: string;

  constructor(action: string, requestId?: string) {
    super('CIRCUIT_BROKEN', 'This agent has been frozen by the aithorized circuit breaker. Stop and wait for a human.', requestId);
    this.action = action;
  }
}

/** The Kill Switch is active for this scope. */
export class AithorizedKillSwitchError extends AithorizedError {
  readonly action: string;

  constructor(action: string, requestId?: string) {
    super('KILL_SWITCH_ACTIVE', '[aithorized] The kill switch is active. All protected actions are blocked. Stop and wait for a human.', requestId);
    this.action = action;
  }
}

/** The workspace is suspended by the service (docs/08 section 3.4): nothing can be approved until it is reactivated. */
export class AithorizedSuspendedError extends AithorizedError {
  readonly action: string;

  constructor(action: string, requestId?: string) {
    super('TENANT_SUSPENDED', '[aithorized] This aithorized account is suspended. All protected actions are blocked. Stop and tell a human.', requestId);
    this.action = action;
  }
}

/** Local policy evaluation produced a DENY (DENY rule / strict default). */
export class AithorizedDeniedError extends AithorizedError {
  readonly action: string;
  readonly ruleId?: string;
  readonly permissionHint?: PermissionHint;

  constructor(action: string, ruleId?: string, permissionHint?: PermissionHint) {
    super('DENIED', deniedMessage(action, ruleId, permissionHint));
    this.action = action;
    if (ruleId) this.ruleId = ruleId;
    if (permissionHint) this.permissionHint = permissionHint;
  }
}

/**
 * The policy would make this call wait longer than the integration can (docs/05 T-33). Refused before any request
 * is created, so no approval is left on a phone for a call the agent has already given up on.
 */
export class AithorizedWaitTooLongError extends AithorizedError {
  readonly action: string;
  readonly ttlSeconds: number;
  readonly maxWaitMs: number;

  constructor(action: string, ttlSeconds: number, maxWaitMs: number) {
    super(
      'WAIT_TOO_LONG',
      `[aithorized] The policy waits up to ${ttlSeconds} s for an approval of \`${action}\`, longer than this integration can wait (${Math.floor(maxWaitMs / 1000)} s). Raise the hook timeout or lower ttlSeconds. The action was not executed.`
    );
    this.action = action;
    this.ttlSeconds = ttlSeconds;
    this.maxWaitMs = maxWaitMs;
  }
}

/** Decision-bundle verification failed (bad signature, hash, quorum, edit). */
export class AithorizedVerificationError extends AithorizedError {
  readonly action: string;
  readonly check: string;

  constructor(action: string, check: string, requestId?: string) {
    super('VERIFICATION_FAILED', `[aithorized] The approval decision for \`${action}\` failed verification (${check}). The action was not executed.`, requestId);
    this.action = action;
    this.check = check;
  }
}

/** An HTTP error from the aithorized API (non-2xx response). */
export class AithorizedHttpError extends AithorizedError {
  readonly status: number;
  readonly errorBody?: unknown;

  constructor(status: number, code: string, message: string, errorBody?: unknown) {
    super(code, message);
    this.status = status;
    if (errorBody !== undefined) this.errorBody = errorBody;
  }
}

/**
 * Map a failed create response to the SDK error it should surface
 * (docs/03 section 7). 5xx are retryable by the caller; everything
 * else is a terminal rejection.
 */
export function isRetryableCreateError(err: unknown): boolean {
  return err instanceof AithorizedHttpError && err.status >= 500;
}

export function rejectedMessage(action: string, feedback: string): string {
  return `[aithorized] The action \`${action}\` was REJECTED by a human reviewer.\nHuman feedback: "${feedback}".\nDo not retry the same action unchanged. Propose a different approach that follows the feedback.`;
}

function buildMatchExample(action: string, argKeys?: string[]): string {
  const match =
    argKeys && argKeys.length > 0
      ? { tool: action, args: Object.fromEntries(argKeys.map((k) => [k, { regex: '...' }])) }
      : { tool: action };
  return JSON.stringify(match);
}

function formatArgList(argKeys?: string[]): string {
  return argKeys && argKeys.length > 0 ? ` (args: ${argKeys.join(', ')})` : '';
}

/** Build the EXPIRED message including which tool, rule, and permission match would allow it. */
export function expiredMessage(action: string, hint?: PermissionHint): string {
  const base = 'No human approval was received within the time limit. The action was not executed.';
  const argList = formatArgList(hint?.argKeys);
  const matchJson = buildMatchExample(action, hint?.argKeys);

  const cause = hint?.ruleId
    ? `matched rule \`${hint.ruleId}\``
    : hint?.reason === 'DEFAULT'
      ? 'matched defaults.unmatched (REQUIRE_APPROVAL)'
      : 'required human approval';

  const details: string[] = [];
  if (hint?.riskLevel) details.push(`risk: ${hint.riskLevel}`);
  if (hint?.degraded) details.push('degraded policy — check AITHORIZED_POLICY_KEY / bundle sync');
  const detailSuffix = details.length > 0 ? ` (${details.join('; ')})` : '';

  const remediation =
    hint?.riskLevel === 'CRITICAL'
      ? `To allow it without prompting, lower the riskLevel or narrow rule \`${hint.ruleId ?? 'policy'}\` (CRITICAL actions cannot use autoRule) for ${matchJson}.`
      : hint?.ruleId
        ? `To allow it without prompting, add an autoRule or narrow rule \`${hint.ruleId}\` for ${matchJson}.`
        : hint?.reason === 'DEFAULT'
          ? `To allow it without prompting, add an autoRule or set defaults.unmatched to ALLOW/OBSERVE for ${matchJson}.`
          : `To allow it without prompting, add an autoRule or adjust the policy rule for ${matchJson}.`;

  return `${base} [aithorized] Tool \`${action}\`${argList} ${cause}${detailSuffix}. ${remediation}`;
}

/** Build the DENIED message with optional policy match guidance. */
export function deniedMessage(action: string, ruleId?: string, hint?: PermissionHint): string {
  const base = `[aithorized] The action \`${action}\` is blocked by policy${ruleId ? ` (rule ${ruleId})` : ''}. It was not executed.`;
  if (!hint) return base;
  const argList = formatArgList(hint.argKeys);
  const matchJson = buildMatchExample(action, hint.argKeys);
  return `${base} Tool \`${action}\`${argList} matched DENY rule \`${ruleId ?? 'policy'}\`; remove or narrow that rule for ${matchJson} to allow it.`;
}
