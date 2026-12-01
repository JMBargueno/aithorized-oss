import { denyOutput, type Guard } from '@aithorized/hook';

/**
 * The OpenClaw `before_tool_call` handler (docs.openclaw.ai/plugins/hooks/tool-policy). Pure: it only needs a
 * guard, so it is tested without OpenClaw. Types mirror openclaw's `PluginHookBeforeToolCallEvent` and
 * `PluginHookBeforeToolCallResult` (src/plugins/hook-types.ts), limited to the fields used here.
 */
export interface BeforeToolCallEvent {
  toolName: string;
  params: Record<string, unknown>;
  runId?: string;
  toolCallId?: string;
}

export interface BeforeToolCallResult {
  params?: Record<string, unknown>;
  block?: boolean;
  blockReason?: string;
}

export interface GuardHookOptions {
  /**
   * How long to wait for a decision before blocking (ms). Keep it below the hook timeout OpenClaw is configured
   * with (`plugins.entries.<id>.hooks.timeouts.before_tool_call`), so aithorized blocks before the host gives up.
   */
  budgetMs: number;
  log?: (line: string) => void;
}

export class DecisionBudgetExceeded extends Error {
  constructor(budgetMs: number) {
    super(`no decision within ${Math.round(budgetMs / 1000)} s`);
    this.name = 'DecisionBudgetExceeded';
  }
}

/** The reason the model reads when a call is blocked: the same fixed texts as the Claude Code hook. */
export function blockReasonFor(err: unknown): string {
  if (err instanceof DecisionBudgetExceeded) {
    return '[aithorized] No human decision arrived in time. The action was not executed.';
  }
  return denyOutput(err).hookSpecificOutput.permissionDecisionReason ?? '[aithorized] The action was not executed.';
}

/**
 * Build the handler. Every path that is not a verified go-ahead blocks (fail closed): a rejection, an expiry, a
 * failed verification, an error, or no decision within the budget.
 *
 * - Allowed, observed or approved unchanged: no decision (`undefined`), so the call runs with its own arguments.
 * - Approved with edits: `params` replaces the arguments with exactly what the human approved.
 * - Paused (a human-signed pause, docs/05 T-30): no decision, so OpenClaw's own policy applies as usual.
 */
export function createBeforeToolCall(guard: Guard, options: GuardHookOptions) {
  return async (event: BeforeToolCallEvent): Promise<BeforeToolCallResult | undefined> => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const budget = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new DecisionBudgetExceeded(options.budgetMs)), options.budgetMs);
    });
    try {
      // maxWaitMs makes the SDK refuse a policy wait longer than the budget before creating a request (docs/05 T-33).
      const outcome = await Promise.race([guard.guard(event.toolName, event.params ?? {}, { maxWaitMs: options.budgetMs }), budget]);
      options.log?.(`[aithorized] ${event.toolName} -> ${outcome.decision}`);
      if (outcome.decision === 'MODIFIED_APPROVED') return { params: outcome.finalArgs as Record<string, unknown> };
      return undefined;
    } catch (err) {
      options.log?.(`[aithorized] ${event.toolName} -> blocked (${(err as Error).name})`);
      return { block: true, blockReason: blockReasonFor(err) };
    } finally {
      clearTimeout(timer);
    }
  };
}
