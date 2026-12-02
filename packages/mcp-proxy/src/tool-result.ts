import {
  AithorizedCircuitBrokenError,
  AithorizedDeniedError,
  AithorizedExpiredError,
  AithorizedKillSwitchError,
  AithorizedRejectedError,
  AithorizedSuspendedError,
  AithorizedVerificationError
} from '@aithorized/sdk';

/**
 * Tool-result builders for the MCP `tools/call` contract (docs/03 section 6).
 *
 * MCP signals a tool failure as a JSON-RPC *result* with `isError: true`
 * (not a JSON-RPC error), so the agent keeps running and reads the human
 * feedback from `content`.
 */

export interface McpTextContent {
  type: 'text';
  text: string;
}

export interface McpToolResult {
  isError?: boolean;
  content: McpTextContent[];
  _meta?: {
    aithorized: {
      status: string;
      requestId?: string;
      humanFeedback?: string;
      doNotRetryIdentical?: boolean;
    };
  };
}

type Status =
  | 'REJECTED'
  | 'EXPIRED'
  | 'CIRCUIT_BROKEN'
  | 'KILLED'
  | 'SUSPENDED'
  | 'DENIED'
  | 'VERIFICATION_FAILED'
  | 'ERROR';

function statusOf(err: unknown): Status {
  if (err instanceof AithorizedRejectedError) return 'REJECTED';
  if (err instanceof AithorizedExpiredError) return 'EXPIRED';
  if (err instanceof AithorizedCircuitBrokenError) return 'CIRCUIT_BROKEN';
  if (err instanceof AithorizedKillSwitchError) return 'KILLED';
  if (err instanceof AithorizedSuspendedError) return 'SUSPENDED';
  if (err instanceof AithorizedDeniedError) return 'DENIED';
  if (err instanceof AithorizedVerificationError) return 'VERIFICATION_FAILED';
  return 'ERROR';
}

/** A fail-closed tool result: `isError: true` with the SDK's fixed message. */
export function rejectedToolResult(err: unknown): McpToolResult {
  const status = statusOf(err);
  const baseMessage = err instanceof Error ? err.message : String(err);
  const meta: McpToolResult['_meta'] = { aithorized: { status } };
  const requestId = (err as { requestId?: string }).requestId;
  if (requestId) meta.aithorized.requestId = requestId;
  if (err instanceof AithorizedRejectedError) {
    meta.aithorized.doNotRetryIdentical = true;
    if (err.feedback) {
      meta.aithorized.humanFeedback = err.feedback;
    }
    const guidance = err.feedback
      ? `${baseMessage}\n\n[aithorized] Human reviewer feedback: "${err.feedback}". Do not retry identical arguments; adjust your plan based on this feedback.`
      : `${baseMessage}\n\n[aithorized] Do not retry identical arguments without human guidance.`;
    return { isError: true, content: [{ type: 'text', text: guidance }], _meta: meta };
  }
  return { isError: true, content: [{ type: 'text', text: baseMessage }], _meta: meta };
}

/**
 * Prepend a human-modification note to an upstream tool result
 * (docs/03 section 6, MODIFIED_APPROVED). The upstream content is kept
 * after the note.
 */
export function withModificationNote(
  upstreamResult: unknown,
  modifiedPaths: string[],
  originalArgs: unknown,
  finalArgs: unknown
): Record<string, unknown> {
  const changed = describeChanges(originalArgs, finalArgs, modifiedPaths);
  const note = `[aithorized] A human approved this action with modifications: ${changed}. The modified action was executed.`;
  const base =
    upstreamResult && typeof upstreamResult === 'object' ? (upstreamResult as Record<string, unknown>) : {};
  const existing = Array.isArray(base.content) ? (base.content as McpTextContent[]) : [];
  return { ...base, content: [{ type: 'text', text: note }, ...existing] };
}

/** A "/amount changed from 45000 to 20000" style list over the changed paths. */
function describeChanges(original: unknown, final: unknown, paths: string[]): string {
  if (paths.length === 0) return '(fields)';
  return paths
    .map((p) => {
      const before = getAt(original, p);
      const after = getAt(final, p);
      return `${p} changed from ${show(before)} to ${show(after)}`;
    })
    .join('; ');
}

function show(value: unknown): string {
  if (value === undefined) return 'absent';
  if (typeof value === 'string') return value;
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function getAt(value: unknown, pointer: string): unknown {
  if (pointer === '') return value;
  let current: unknown = value;
  for (const raw of pointer.slice(1).split('/')) {
    if (current === null || typeof current !== 'object') return undefined;
    const segment = raw.replace(/~1/g, '/').replace(/~0/g, '~');
    current = (current as Record<string, unknown>)[segment];
  }
  return current;
}
