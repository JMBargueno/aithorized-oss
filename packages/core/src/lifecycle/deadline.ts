import { CoreError } from '../errors.js';

/**
 * Local deadline and create-retry helpers (docs/02 section 3.5,
 * fail-closed matrix in docs/05 section 5).
 *
 * The SDK enforces its own deadline and does not depend on the backend
 * to say "no". If the deadline fires, the request resolves EXPIRED
 * locally and nothing is executed.
 */

export const CLOCK_SKEW_ALLOWANCE_MS = 5000;
export const MAX_CREATE_ATTEMPTS = 3;

export interface LocalDeadline {
  /** Absolute deadline in ms epoch: expiresAt + clock skew allowance. */
  deadlineMs: number;
  /** Whether the deadline has passed at nowMs. */
  expired(nowMs?: number): boolean;
  msRemaining(nowMs?: number): number;
  /** Resolves when the deadline is reached (immediately if already past). */
  wait(): Promise<void>;
}

export function createLocalDeadline(
  expiresAt: string,
  options: { clockSkewAllowanceMs?: number; now?: () => number } = {}
): LocalDeadline {
  const expiresMs = Date.parse(expiresAt);
  if (Number.isNaN(expiresMs)) {
    throw new CoreError('INVALID_EXPIRES_AT', `invalid expiresAt: ${expiresAt}`);
  }
  const clockSkewAllowanceMs = options.clockSkewAllowanceMs ?? CLOCK_SKEW_ALLOWANCE_MS;
  const now = options.now ?? (() => Date.now());
  const deadlineMs = expiresMs + clockSkewAllowanceMs;

  return {
    deadlineMs,
    expired: (at = now()) => at >= deadlineMs,
    msRemaining: (at = now()) => Math.max(0, deadlineMs - at),
    wait: () =>
      new Promise<void>((resolve) => {
        const delay = deadlineMs - now();
        if (delay <= 0) {
          resolve();
          return;
        }
        unrefTimer(setTimeout(resolve, delay));
      })
  };
}

/**
 * Whether another create attempt is allowed (docs/03 section 7: 5xx ->
 * retry create <= 3 times within the deadline, same Idempotency-Key).
 */
export function shouldRetryCreate(attempt: number, nowMs: number, deadlineMs: number): boolean {
  return attempt < MAX_CREATE_ATTEMPTS && nowMs < deadlineMs;
}

/**
 * Await a resolution until the local deadline. Returns the resolved
 * value, or the expired marker if the deadline fired first or the
 * resolution promise rejected — the caller must then resolve EXPIRED
 * and execute nothing (a rejected resolution is itself a fail-closed
 * signal; it never propagates out of this helper).
 */
export async function awaitResolutionBeforeDeadline<T>(
  resolution: Promise<T>,
  deadline: LocalDeadline
): Promise<{ resolved: true; value: T } | { resolved: false; expired: true }> {
  if (deadline.msRemaining() <= 0) {
    try {
      await resolution;
    } catch {
      // Rejected resolution: fail-closed, nothing executed.
    }
    return { resolved: false, expired: true };
  }

  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadlinePromise = new Promise<'deadline'>((resolve) => {
    timer = setTimeout(() => resolve('deadline'), deadline.msRemaining());
    unrefTimer(timer);
  });

  try {
    const first = await Promise.race([
      resolution.then(
        (value) => ({ kind: 'resolution' as const, value }),
        () => ({ kind: 'rejected' as const })
      ),
      deadlinePromise.then(() => ({ kind: 'deadline' as const }))
    ]);
    return first.kind === 'resolution' ? { resolved: true, value: first.value } : { resolved: false, expired: true };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/** Node timers have unref() (a pending deadline must not keep the process alive); browser and React Native timers are plain numbers. */
function unrefTimer(timer: unknown): void {
  (timer as { unref?: () => void } | null)?.unref?.();
}
