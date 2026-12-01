import type { EditableField } from '@aithorized/core';
import type { DryRunPreview, GuardCallOptions, GuardOutcome } from '@aithorized/sdk';
import { allowOutput, denyOutput, type HookOutput } from './output.js';
import type { ClaudePreToolUsePayload } from './payload.js';

/**
 * The guard seam. `Aithorized` from `@aithorized/sdk` satisfies it; tests
 * inject a fake. Every tool call is evaluated here — the LLM never decides
 * whether a call is protected (docs/02 section 1, zero-trust).
 */
export interface Guard {
  guard(action: string, args: unknown, options?: GuardCallOptions): Promise<GuardOutcome>;
}

/** Per-tool guard overrides keyed by tool name. */
export interface ToolGuardOptions {
  editableFields?: EditableField[];
  dryRun?: (args: unknown) => DryRunPreview | Promise<DryRunPreview>;
  reason?: string;
  environment?: string;
}

export interface HookRunOptions {
  guard: Guard;
  tools?: Record<string, ToolGuardOptions>;
  log?: (line: string) => void;
}

export interface HookResult {
  /** `{}` (no decision) while paused, so Claude Code applies its own permission rules as usual. */
  output: HookOutput | Record<string, never>;
  exitCode: number;
}

/**
 * Run the hook for one tool call (docs/02 section 3.3). The hook only gates
 * the call — it never executes the tool itself. On a proceed outcome it
 * returns `allow` (with `updatedInput` for a modified approval); on any
 * failure it returns `deny` (fail-closed).
 */
export async function runHook(payload: ClaudePreToolUsePayload, options: HookRunOptions): Promise<HookResult> {
  const toolName = payload.tool_name;
  const args = payload.tool_input ?? {};
  const toolOpts = options.tools?.[toolName];

  const guardOptions: GuardCallOptions = {};
  if (toolOpts?.editableFields) guardOptions.editableFields = toolOpts.editableFields;
  if (toolOpts?.dryRun) guardOptions.dryRun = toolOpts.dryRun;
  if (toolOpts?.reason) guardOptions.reason = toolOpts.reason;
  if (toolOpts?.environment) guardOptions.environment = toolOpts.environment;

  try {
    const outcome = await options.guard.guard(toolName, args, guardOptions);
    options.log?.(`[aithorized-hook] ${toolName} -> ${outcome.decision}`);
    // A human-signed pause (docs/05 T-30): no decision from aithorized, so Claude Code asks as it normally would.
    if (outcome.decision === 'PAUSED') return { output: {}, exitCode: 0 };
    return { output: allowOutput(outcome), exitCode: 0 };
  } catch (err) {
    options.log?.(`[aithorized-hook] ${toolName} -> deny (${(err as Error).name})`);
    return { output: denyOutput(err), exitCode: 0 };
  }
}
