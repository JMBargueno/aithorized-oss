import {
  bundleStateFromVerification,
  mergePolicies,
  verifyBundle,
  type PinnedPolicyKey,
  type PolicyBundle,
  type PolicyDocument,
  type EffectivePolicy
} from '@aithorized/core';
import type { AithorizedTransport } from './transport.js';
import { toCorePinnedKeys, type PinnedPolicyKey as SdkPinnedPolicyKey } from './types.js';

/** How often (ms) the signed bundle is re-fetched (docs/03 section 2.6). */
export const POLICY_REFRESH_MS = 60_000;

/**
 * Produces the effective policy in force: fetch the signed bundle, verify
 * it against the pinned key, and merge it with the local document. Any
 * bad/missing/stale bundle degrades to the strictest policy (fail-closed,
 * docs/05 section 5).
 */
export class PolicySource {
  private cache: { effective: EffectivePolicy; fetchedAtMs: number } | null = null;
  private inFlight: Promise<EffectivePolicy> | null = null;
  private lastValidVersion: number | null = null;
  private generation = 0;

  constructor(
    private readonly transport: AithorizedTransport,
    private readonly pinnedKey: SdkPinnedPolicyKey | readonly SdkPinnedPolicyKey[] | null,
    private readonly local: PolicyDocument | null,
    private readonly now: () => number,
    private readonly refreshMs: number = POLICY_REFRESH_MS
  ) {}

  /** The SDK's pinned key(s) as core's accept-list (Ed25519 KeyObjects). */
  private pinned(): PinnedPolicyKey[] | null {
    if (!this.pinnedKey) return null;
    const keys = toCorePinnedKeys(this.pinnedKey);
    return keys.length > 0 ? keys : null;
  }

  /**
   * Invalidate the cached bundle so the next `getEffective()` fetches a fresh one.
   * When `minVersion` is provided, only invalidates if the cache is missing or older.
   */
  invalidate(minVersion?: number): void {
    if (
      minVersion !== undefined &&
      this.cache &&
      this.cache.effective.version !== undefined &&
      this.cache.effective.version >= minVersion
    ) {
      return;
    }
    this.cache = null;
    this.generation++;
  }

  /**
   * Return the effective policy, refreshing the bundle unless a fresh
   * cached copy is available. `force` bypasses the cache.
   */
  async getEffective(force = false): Promise<EffectivePolicy> {
    const nowMs = this.now();
    if (!force && this.cache && nowMs - this.cache.fetchedAtMs < this.refreshMs) return this.cache.effective;
    if (this.inFlight && !force) return this.inFlight;

    const startGen = this.generation;
    const promise = this.fetchAndVerify(nowMs, startGen);
    this.inFlight = promise;
    try {
      return await promise;
    } finally {
      if (this.inFlight === promise) this.inFlight = null;
    }
  }

  private async fetchAndVerify(nowMs: number, startGen: number): Promise<EffectivePolicy> {
    let bundle: PolicyBundle | null;
    try {
      bundle = await this.transport.policyBundle();
    } catch {
      bundle = null;
    }

    let state =
      this.pinned() && bundle
        ? bundleStateFromVerification(
            verifyBundle(bundle as unknown as { version?: number; signature: string; keyId: string } & Record<string, unknown>, this.pinned() as PinnedPolicyKey[], nowMs)
          )
        : 'missing';

    // Anti-downgrade: never accept a lower bundle version than one already verified by this client.
    if (
      state === 'valid' &&
      bundle &&
      this.lastValidVersion !== null &&
      typeof bundle.version === 'number' &&
      bundle.version < this.lastValidVersion
    ) {
      state = 'invalid';
    }
    if (state === 'valid' && bundle && typeof bundle.version === 'number') {
      this.lastValidVersion = bundle.version;
    }

    const effective = mergePolicies(this.local, bundle, { bundleState: state });
    // Only populate the cache if no invalidation occurred while the fetch was in flight.
    if (this.generation === startGen) {
      this.cache = { effective, fetchedAtMs: nowMs };
    }
    return effective;
  }
}
