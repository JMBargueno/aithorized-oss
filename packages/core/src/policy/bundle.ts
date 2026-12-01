import { type KeyObject } from 'node:crypto';
import { PolicyError } from '../errors.js';
import { jcs } from '../crypto/jcs.js';
import { verifyEd25519 } from '../crypto/sign.js';

/**
 * Signed policy bundle verification (checklist C-06,
 * docs/02 section 3.4).
 *
 * The bundle is signed with Ed25519 over JCS(bundle without the
 * "signature" field) using the server policy key. The public key is
 * pinned in the SDK; rotation happens through a signed key-rotation
 * record.
 *
 * Bundle status drives policy degradation (see merge.ts):
 *   ok      -> normal merge
 *   stale   -> > STALE_AFTER_MS without refresh (fail-closed matrix)
 *   invalid -> bad signature, unknown key or unparsable bundle
 */

export const STALE_AFTER_MS = 24 * 60 * 60 * 1000; // 24 h

export type BundleStatus = 'ok' | 'stale' | 'invalid';

export interface BundleVerification {
  status: BundleStatus;
  /** Present when status is ok or stale. */
  version?: number | undefined;
  reason?: string | undefined;
}

export interface PinnedPolicyKey {
  keyId: string;
  publicKey: KeyObject; // Ed25519
}

/**
 * One pinned key, or an accept-list of them (checklist C-06: key rotation). During a rotation the SDK pins both the
 * outgoing and the incoming key; each signed document names its `keyId` and is checked against that key only.
 */
export type PinnedPolicyKeys = PinnedPolicyKey | readonly PinnedPolicyKey[];

/** The pinned key a document signed under `keyId` must verify with, or undefined when that key is not pinned. */
export function pinnedKeyFor(pinned: PinnedPolicyKeys, keyId: string): PinnedPolicyKey | undefined {
  const keys: readonly PinnedPolicyKey[] = Array.isArray(pinned) ? pinned : [pinned as PinnedPolicyKey];
  return keys.find((k) => k.keyId === keyId);
}

/** Remove the signature field (and keyId is kept: it is part of the signed content? No — see note). */
export function bundleSigningContent(bundle: Record<string, unknown>): string {
  const { signature: _signature, ...rest } = bundle;
  return jcs(rest);
}

/**
 * Verify the bundle signature against the pinned key.
 * `signaturedAt` (ms epoch) is when the client last refreshed the bundle;
 * the bundle itself is only as fresh as its signature check.
 */
export function verifyBundle(
  bundle: { version?: number; signature: string; keyId: string } & Record<string, unknown>,
  pinnedKeys: PinnedPolicyKeys,
  nowMs: number,
  lastRefreshMs?: number
): BundleVerification {
  let content: string;
  try {
    content = bundleSigningContent(bundle);
  } catch (err) {
    return { status: 'invalid', reason: `unparseable bundle: ${(err as Error).message}` };
  }

  const pinnedKey = pinnedKeyFor(pinnedKeys, bundle.keyId);
  if (!pinnedKey) {
    return { status: 'invalid', reason: `unknown policy key: ${bundle.keyId}` };
  }

  let valid: boolean;
  try {
    valid = verifyEd25519(pinnedKey.publicKey, content, bundle.signature);
  } catch (err) {
    return { status: 'invalid', reason: `signature check failed: ${(err as Error).message}` };
  }
  if (!valid) {
    return { status: 'invalid', reason: 'bundle signature mismatch' };
  }

  const age = lastRefreshMs === undefined ? 0 : nowMs - lastRefreshMs;
  if (age > STALE_AFTER_MS) {
    return { status: 'stale', version: bundle.version, reason: `bundle not refreshed for ${Math.round(age / 60000)} min` };
  }

  return { status: 'ok', version: bundle.version };
}

/**
 * Compute the bundle state for mergePolicies from a verification result,
 * treating a missing bundle as 'missing'.
 */
export function bundleStateFromVerification(
  verification: BundleVerification | null
): 'valid' | 'stale' | 'invalid' | 'missing' {
  if (!verification) return 'missing';
  if (verification.status === 'ok') return 'valid';
  if (verification.status === 'stale') return 'stale';
  return 'invalid';
}

export function assertOk(verification: BundleVerification): void {
  if (verification.status !== 'ok') {
    throw new PolicyError('POLICY_INVALID', `bundle not ok: ${verification.reason ?? verification.status}`);
  }
}
