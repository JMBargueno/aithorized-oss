import type { Guard, ToolGuardOptions } from './handler.js';
import { denyOutput } from './output.js';

/**
 * `aithorized-hook generic`: a framework-neutral protocol for agents whose plugins are not TypeScript (Hermes Agent's
 * Python plugins call it as a subprocess). The verification stays here, in one place.
 *
 * stdin:  { "tool_name": "terminal", "args": { ... }, "session_id": "..." }   (`tool_input` is accepted for `args`)
 * stdout: { "decision": "allow" }                                  run the call with its own arguments
 *         { "decision": "modify", "args": { ... } }                run it with exactly these (approved with edits)
 *         { "decision": "deny", "reason": "..." }                  do not run it; show the reason to the model
 *         { "decision": "none" }                                   no decision (a signed pause): the host's own rules
 * Exit code 0 with one of those; any failure of the hook itself is exit 2 with the reason on stderr (callers must
 * treat anything but a well-formed decision as deny).
 */
export interface GenericPayload {
  tool_name: string;
  args: Record<string, unknown>;
  session_id?: string;
}

export type GenericDecision =
  | { decision: 'allow' }
  | { decision: 'modify'; args: Record<string, unknown> }
  | { decision: 'deny'; reason: string }
  | { decision: 'none' };

export function parseGenericPayload(raw: string): GenericPayload {
  if (!raw.trim()) throw new Error('empty payload on stdin');
  const parsed = JSON.parse(raw) as unknown;
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('payload is not an object');
  const p = parsed as { tool_name?: unknown; args?: unknown; tool_input?: unknown; session_id?: unknown };
  if (typeof p.tool_name !== 'string' || p.tool_name.length === 0) throw new Error('payload needs a tool_name');
  const args = p.args ?? p.tool_input ?? {};
  if (args === null || typeof args !== 'object' || Array.isArray(args)) throw new Error('args must be an object');
  const payload: GenericPayload = { tool_name: p.tool_name, args: args as Record<string, unknown> };
  if (typeof p.session_id === 'string') payload.session_id = p.session_id;
  return payload;
}

/** Decide on one call. Every failure of the guard is a deny with the fixed reason (fail closed). */
export async function runGeneric(
  payload: GenericPayload,
  options: { guard: Guard; tools?: Record<string, ToolGuardOptions>; log?: (line: string) => void }
): Promise<GenericDecision> {
  const toolOpts = options.tools?.[payload.tool_name];
  const guardOptions: Parameters<Guard['guard']>[2] = {};
  if (toolOpts?.editableFields) guardOptions.editableFields = toolOpts.editableFields;
  if (toolOpts?.reason) guardOptions.reason = toolOpts.reason;
  if (toolOpts?.environment) guardOptions.environment = toolOpts.environment;
  try {
    const outcome = await options.guard.guard(payload.tool_name, payload.args, guardOptions);
    options.log?.(`[aithorized-hook] ${payload.tool_name} -> ${outcome.decision}`);
    if (outcome.decision === 'PAUSED') return { decision: 'none' };
    if (outcome.decision === 'MODIFIED_APPROVED') return { decision: 'modify', args: outcome.finalArgs as Record<string, unknown> };
    return { decision: 'allow' };
  } catch (err) {
    options.log?.(`[aithorized-hook] ${payload.tool_name} -> deny (${(err as Error).name})`);
    return { decision: 'deny', reason: denyOutput(err).hookSpecificOutput.permissionDecisionReason ?? '[aithorized] The action was not executed.' };
  }
}
