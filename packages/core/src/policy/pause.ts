import { PolicyError } from '../errors.js';
import type { EffectivePolicy, Pause, PauseMode } from './types.js';

/** A pause lasts at most this long after it is set (like a temporary auto-approval, docs/05 T-08). */
export const MAX_PAUSE_MS = 24 * 60 * 60 * 1000;

export const PAUSE_MODES: readonly PauseMode[] = ['PASSTHROUGH', 'AUTO_APPROVE', 'AUTO_DENY'];

/**
 * The pause in force for `agentId` at `nowMs`, if any. Only a pause carried by a valid signed bundle counts: a
 * degraded policy (stale, invalid or missing bundle) is never paused, and a pause scoped to agents does not
 * cover a caller that names no agent.
 */
export function activePause(policy: EffectivePolicy, agentId: string | undefined, nowMs: number): Pause | undefined {
  const pause = policy.pause;
  if (!pause || policy.degraded) return undefined;
  const until = Date.parse(pause.until);
  if (Number.isNaN(until) || nowMs >= until) return undefined;
  if (pause.agentIds && pause.agentIds.length > 0) {
    if (agentId === undefined || !pause.agentIds.includes(agentId)) return undefined;
  }
  return pause;
}

/** Server-side limits on a new pause: a valid `until`, in the future and at most 24 h away. */
export function assertPauseLimits(pause: Pick<Pause, 'until' | 'agentIds' | 'mode' | 'includeCritical'>, nowMs: number): void {
  const until = Date.parse(pause.until);
  if (Number.isNaN(until)) throw new PolicyError('POLICY_INVALID', 'pause: invalid until');
  if (until <= nowMs) throw new PolicyError('POLICY_INVALID', 'pause: until must be in the future');
  if (until - nowMs > MAX_PAUSE_MS) throw new PolicyError('POLICY_INVALID', 'pause: at most 24 hours');
  if (pause.agentIds !== undefined && (!Array.isArray(pause.agentIds) || pause.agentIds.some((a) => typeof a !== 'string'))) {
    throw new PolicyError('POLICY_INVALID', 'pause: agentIds must be a list of agent ids');
  }
  if (pause.mode !== undefined && !PAUSE_MODES.includes(pause.mode)) {
    throw new PolicyError('POLICY_INVALID', `pause: invalid mode ${String(pause.mode)}`);
  }
  if (pause.includeCritical !== undefined && typeof pause.includeCritical !== 'boolean') {
    throw new PolicyError('POLICY_INVALID', 'pause: includeCritical must be a boolean');
  }
}
