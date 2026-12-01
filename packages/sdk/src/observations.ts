import type { AithorizedTransport } from './transport.js';
import type { Observation, ObservationsBatch } from './types.js';

/** Max observations per batch (docs/03 section 2.5). */
export const MAX_OBSERVATIONS_PER_BATCH = 500;

/**
 * Non-blocking Shadow-Mode observation queue (docs/02 section 7).
 *
 * `record` is synchronous and never throws. Batches are flushed in the
 * background and dropped on failure — the agent must never be blocked by
 * Shadow Mode.
 */
export class ObservationQueue {
  private items: Observation[] = [];
  private inflight: Promise<void> | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;

  constructor(
    private readonly transport: AithorizedTransport,
    private readonly agentId: string,
    private readonly flushMs = 5000,
    private readonly now: () => number = () => Date.now()
  ) {}

  /** Queue an observation. Never throws; flushes when the batch is full or after `flushMs`. */
  record(observation: Observation): void {
    this.items.push(observation);
    if (this.items.length >= MAX_OBSERVATIONS_PER_BATCH) {
      void this.flush();
      return;
    }
    if (!this.timer && this.flushMs > 0) {
      this.timer = setTimeout(() => {
        this.timer = null;
        void this.flush();
      }, this.flushMs);
      if (typeof this.timer === 'object' && typeof this.timer.unref === 'function') {
        this.timer.unref();
      }
    }
  }

  get pending(): number {
    return this.items.length;
  }

  /** Flush the current batch. Swallows errors (drop, never block). */
  async flush(): Promise<void> {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    if (this.inflight) await this.inflight;
    if (this.items.length === 0) return;
    const batch: ObservationsBatch = { agentId: this.agentId, observations: this.items.splice(0, this.items.length) };
    this.inflight = (async () => {
      try {
        await this.transport.observations(batch);
      } catch {
        // Drop the batch; the agent must never be blocked by Shadow Mode.
      }
    })();
    await this.inflight;
    this.inflight = null;
  }
}
