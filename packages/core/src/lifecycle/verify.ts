import { jcs } from '../crypto/jcs.js';
import { payloadHash } from '../crypto/hash.js';
import { verifyEcdsaP256, verifyEd25519 } from '../crypto/sign.js';
import { decisionSigningInput } from '../crypto/sign.js';
import { pinnedKeyFor, type PinnedPolicyKeys } from '../policy/bundle.js';
import { VerificationError, type VerificationCode } from '../errors.js';
import type { RiskLevel } from '../policy/types.js';

/**
 * SDK-side decision bundle verification (docs/03 section 2.3).
 *
 * All checks are mandatory; ANY failure means the payload must NOT be
 * executed (fail-closed). The SDK executes only finalPayload, never the
 * original LLM arguments.
 */

export type RequestStatus = 'PENDING' | 'APPROVED' | 'MODIFIED_APPROVED' | 'REJECTED' | 'EXPIRED' | 'CIRCUIT_BROKEN';

/**
 * Device key classes (docs/02 section 6.2):
 * - STRONG: biometrics on every signature. Any decision, security actions, enrollment.
 * - QUICK: user presence. LOW/MEDIUM decisions only.
 * - SESSION: hardware-bound, no user authentication. Transport proof only (WebSocket handshake);
 *   it can never sign a decision, an action or an HTTP proof-of-possession.
 */
export type KeyClass = 'QUICK' | 'STRONG' | 'SESSION';

export const KEY_CLASSES: readonly KeyClass[] = ['QUICK', 'STRONG', 'SESSION'];

const QUICK_ALLOWED_RISKS: ReadonlySet<RiskLevel> = new Set(['LOW', 'MEDIUM']);

/** Allow-list: may a key of this class sign a decision at this risk level? Unknown classes never can. */
export function keyClassCanDecide(keyClass: string, riskLevel: RiskLevel): boolean {
  if (keyClass === 'STRONG') return true;
  if (keyClass === 'QUICK') return QUICK_ALLOWED_RISKS.has(riskLevel);
  return false;
}

export interface DeviceDirectoryKey {
  keyId: string; // dev_...:STRONG, dev_...:QUICK or dev_...:SESSION
  userId: string;
  class: KeyClass;
  publicJwk: { kty: 'EC'; crv: 'P-256'; x: string; y: string };
  revoked: boolean;
}

/**
 * The tenant's device key directory (checklist C-07). When signed, `signature` is Ed25519 by the server key
 * `keyId` over `directorySigningInput({ tenantId, version, keys })`; the SDK verifies it with its pinned key.
 */
export interface DeviceKeyDirectory {
  version: number;
  keys: DeviceDirectoryKey[];
  tenantId?: string;
  keyId?: string;
  signature?: string;
}

export const DIRECTORY_DOMAIN = 'AITHORIZED-DIRECTORY-V1';

/** Domain-separated, so a directory signature can never be replayed as a policy-bundle signature (same key). */
export function directorySigningInput(directory: { tenantId: string; version: number; keys: DeviceDirectoryKey[] }): string {
  return `${DIRECTORY_DOMAIN}\n${jcs({ tenantId: directory.tenantId, version: directory.version, keys: directory.keys })}`;
}

/** True when the directory is signed by the pinned key, for this tenant. */
export function verifyDirectory(directory: DeviceKeyDirectory, pinnedKeys: PinnedPolicyKeys, tenantId: string): boolean {
  const pinned = directory.keyId ? pinnedKeyFor(pinnedKeys, directory.keyId) : undefined;
  if (!directory.signature || !pinned || directory.tenantId !== tenantId) return false;
  try {
    return verifyEd25519(
      pinned.publicKey,
      directorySigningInput({ tenantId, version: directory.version, keys: directory.keys }),
      directory.signature
    );
  } catch {
    return false;
  }
}

export interface DecisionObject {
  v: number;
  tenantId: string;
  requestId: string;
  decision: 'APPROVE' | 'APPROVE_MODIFIED' | 'REJECT';
  payloadHash: string;
  finalPayloadHash: string | null;
  feedbackHash: string | null;
  policyVersion: number;
  signedAt: string;
  nonce: string;
}

export interface DecisionSignature {
  userId: string;
  deviceId: string;
  keyId: string;
  publicJwk: { kty: 'EC'; crv: 'P-256'; x: string; y: string };
  decisionObject: DecisionObject;
  signature: string; // base64url DER
  timestamp: string;
}

export interface DecisionBundle {
  requestId: string;
  tenantId: string;
  status: RequestStatus;
  payloadHash: string;
  finalPayload: unknown;
  finalPayloadHash: string | null;
  rejectionFeedback: string | null;
  policyVersion: number;
  signatures: DecisionSignature[];
  deviceKeyDirectory: DeviceKeyDirectory;
}

export interface EditableField {
  /** RFC 6901 JSON Pointer into the payload (e.g. "/amount"). */
  path: string;
  type: 'string' | 'integer' | 'number' | 'boolean' | 'enum';
  label?: string;
  min?: number;
  max?: number;
  enum?: unknown[];
  pattern?: string;
}

export interface VerifyDecisionOptions {
  originalPayload: unknown;
  editableFields: EditableField[];
  approversRequired: number;
  riskLevel: RiskLevel;
  tenantId: string;
  requestId: string;
  /**
   * The pinned server key. When set, the bundle's device key directory must be signed by it for this tenant
   * (C-07); otherwise a compromised backend could list a key it controls.
   */
  pinnedDirectoryKey?: PinnedPolicyKeys;
}

export type VerificationResult =
  | { ok: true; finalPayload: unknown }
  | { ok: false; error: VerificationError };

function sameJwk(a: { x: string; y: string; crv: string }, b: { x: string; y: string; crv: string }): boolean {
  return a.crv === b.crv && a.x === b.x && a.y === b.y;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object') return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function deepEqual(a: unknown, b: unknown): boolean {
  try {
    return jcs(a) === jcs(b);
  } catch {
    return false;
  }
}

function escapePointer(segment: string): string {
  return segment.replace(/~/g, '~0').replace(/\//g, '~1');
}

function unescapePointer(segment: string): string {
  return segment.replace(/~1/g, '/').replace(/~0/g, '~');
}

/** Walk a JSON pointer (RFC 6901) into a value; undefined if absent. */
function getAtPointer(value: unknown, pointer: string): unknown {
  if (pointer === '') return value;
  if (!pointer.startsWith('/')) return undefined;
  let current: unknown = value;
  for (const raw of pointer.slice(1).split('/')) {
    if (current === null || typeof current !== 'object') return undefined;
    const segment = unescapePointer(raw);
    if (Array.isArray(current)) {
      if (!current.some((_, i) => i === Number(segment))) return undefined;
      current = current[Number(segment)];
    } else {
      const record = current as Record<string, unknown>;
      if (!(segment in record)) return undefined;
      current = record[segment];
    }
  }
  return current;
}

/** Collect JSON-pointer paths where the two values differ (deepest changed nodes). */
function collectChangedPaths(a: unknown, b: unknown, prefix: string, out: string[]): void {
  if (isPlainObject(a) && isPlainObject(b)) {
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    for (const key of keys) {
      const inA = key in a;
      const inB = key in b;
      if (!inA || !inB || !deepEqual(a[key], b[key])) {
        collectChangedPaths(a[key], b[key], `${prefix}/${escapePointer(key)}`, out);
      }
    }
    return;
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) {
      out.push(prefix);
      return;
    }
    for (let i = 0; i < a.length; i++) {
      if (!deepEqual(a[i], b[i])) {
        collectChangedPaths(a[i], b[i], `${prefix}/${i}`, out);
      }
    }
    return;
  }
  if (!deepEqual(a, b)) out.push(prefix);
}

/** A changed path is allowed iff it is an editable path or inside an editable path. */
function changeIsEditable(changedPath: string, editableFields: EditableField[]): boolean {
  for (const field of editableFields) {
    if (field.path === changedPath) return true;
    if (changedPath.startsWith(field.path + '/')) return true;
  }
  return false;
}

/** Validate an edited value against its EditableField constraints. */
function valueSatisfiesField(field: EditableField, value: unknown): boolean {
  switch (field.type) {
    case 'string':
      if (typeof value !== 'string') return false;
      if (field.pattern !== undefined) {
        try {
          if (!new RegExp(field.pattern).test(value)) return false;
        } catch {
          return false;
        }
      }
      return true;
    case 'integer':
      return typeof value === 'number' && Number.isInteger(value) && withinBounds(field, value);
    case 'number':
      return typeof value === 'number' && Number.isFinite(value) && withinBounds(field, value);
    case 'boolean':
      return typeof value === 'boolean';
    case 'enum': {
      const list = field.enum ?? [];
      return list.some((option) => deepEqual(option, value));
    }
  }
}

function withinBounds(field: EditableField, value: number): boolean {
  if (field.min !== undefined && value < field.min) return false;
  if (field.max !== undefined && value > field.max) return false;
  return true;
}

/**
 * Verify a decision bundle against the original request (docs/03
 * section 2.3 checklist). Any failure returns { ok: false } with the
 * first failing check — the SDK must not execute.
 */
export function verifyDecisionBundle(bundle: DecisionBundle, options: VerifyDecisionOptions): VerificationResult {
  const fail = (code: VerificationCode, message: string): VerificationResult => ({
    ok: false,
    error: new VerificationError(code, message)
  });

  // 1. Status must be an approval.
  if (bundle.status !== 'APPROVED' && bundle.status !== 'MODIFIED_APPROVED') {
    return fail('BAD_STATUS', `status ${bundle.status} is not an approval`);
  }

  if (options.pinnedDirectoryKey && !verifyDirectory(bundle.deviceKeyDirectory, options.pinnedDirectoryKey, options.tenantId)) {
    return fail('DIRECTORY_UNVERIFIED', 'device key directory is not signed by the pinned key for this tenant');
  }

  const directory = new Map<string, DeviceDirectoryKey>();
  for (const key of bundle.deviceKeyDirectory.keys) directory.set(key.keyId, key);

  const approvedUserIds = new Set<string>();
  let firstPayloadHashMismatch: string | undefined;

  for (const signature of bundle.signatures) {
    // 2. Key must be in the signed directory and not revoked.
    const dirKey = directory.get(signature.keyId);
    if (!dirKey) {
      return fail('KEY_NOT_IN_DIRECTORY', `key ${signature.keyId} is not in the device key directory`);
    }
    if (dirKey.revoked) {
      return fail('KEY_REVOKED', `key ${signature.keyId} is revoked`);
    }
    // The signature must be made by the directory's key for that keyId, by the directory's user (C-07):
    // the key and user carried inside the signature entry are only claims.
    if (!sameJwk(signature.publicJwk, dirKey.publicJwk)) {
      return fail('KEY_MISMATCH', `signature of ${signature.keyId} carries a key that is not the directory key`);
    }
    if (signature.userId !== dirKey.userId) {
      return fail('KEY_MISMATCH', `signature of ${signature.keyId} claims user ${signature.userId}, the key belongs to ${dirKey.userId}`);
    }
    // Key class must be sufficient for the risk level.
    if (!keyClassCanDecide(dirKey.class, options.riskLevel)) {
      return fail('INSUFFICIENT_KEY_CLASS', `${dirKey.class} key ${signature.keyId} cannot approve risk ${options.riskLevel}`);
    }
    // The signature commits to the same request and original payload.
    const decisionObject = signature.decisionObject;
    if (
      decisionObject.requestId !== options.requestId ||
      decisionObject.tenantId !== options.tenantId ||
      decisionObject.payloadHash !== bundle.payloadHash
    ) {
      return fail(
        'FIELD_MISMATCH',
        `decisionObject for key ${signature.keyId} does not match requestId/tenantId/payloadHash`
      );
    }
    // Every signature commits to the same final payload hash.
    if (decisionObject.finalPayloadHash !== bundle.finalPayloadHash) {
      if (!firstPayloadHashMismatch) firstPayloadHashMismatch = signature.keyId;
    }
    // The signature itself must be valid (strict DER, low-S).
    let valid: boolean;
    try {
      valid = verifyEcdsaP256(dirKey.publicJwk, decisionSigningInput(decisionObject), signature.signature);
    } catch (err) {
      return fail('INVALID_SIGNATURE', `signature of ${signature.keyId} is malformed: ${(err as Error).message}`);
    }
    if (!valid) {
      return fail('INVALID_SIGNATURE', `signature of ${signature.keyId} is invalid`);
    }
    // Only approvals count toward quorum.
    if (decisionObject.decision === 'APPROVE' || decisionObject.decision === 'APPROVE_MODIFIED') {
      approvedUserIds.add(dirKey.userId);
    }
  }

  // 3. Quorum of distinct users.
  if (approvedUserIds.size < options.approversRequired) {
    return fail(
      'QUORUM_NOT_REACHED',
      `only ${approvedUserIds.size} distinct approver(s), required ${options.approversRequired}`
    );
  }
  if (firstPayloadHashMismatch) {
    return fail('FIELD_MISMATCH', `signature ${firstPayloadHashMismatch} does not commit to the bundle finalPayloadHash`);
  }

  // 4. finalPayload must hash to finalPayloadHash.
  if (bundle.finalPayloadHash === null) {
    return fail('FINAL_PAYLOAD_HASH_MISMATCH', 'finalPayloadHash is missing');
  }
  let recomputed: string;
  try {
    recomputed = payloadHash(bundle.finalPayload);
  } catch (err) {
    return fail('FINAL_PAYLOAD_HASH_MISMATCH', `finalPayload is not canonicalizable: ${(err as Error).message}`);
  }
  if (recomputed !== bundle.finalPayloadHash) {
    return fail('FINAL_PAYLOAD_HASH_MISMATCH', `sha256(JCS(finalPayload)) != finalPayloadHash`);
  }
  if (bundle.status === 'APPROVED') {
    if (recomputed !== bundle.payloadHash) {
      return fail('FINAL_PAYLOAD_HASH_MISMATCH', 'APPROVED finalPayloadHash differs from payloadHash');
    }
    if (!deepEqual(bundle.finalPayload, options.originalPayload)) {
      return fail('FINAL_PAYLOAD_HASH_MISMATCH', 'APPROVED finalPayload differs from the original payload');
    }
  }

  // 5. finalPayload may differ from the original only at editable paths,
  // within their constraints.
  const changedPaths: string[] = [];
  collectChangedPaths(options.originalPayload, bundle.finalPayload, '', changedPaths);
  for (const changed of changedPaths) {
    if (!changeIsEditable(changed, options.editableFields)) {
      return fail('EDIT_NOT_ALLOWED', `path ${changed} is not editable`);
    }
  }
  for (const field of options.editableFields) {
    if (changedPaths.some((p) => p === field.path || p.startsWith(field.path + '/') || field.path.startsWith(p + '/'))) {
      const edited = getAtPointer(bundle.finalPayload, field.path);
      if (edited === undefined && getAtPointer(options.originalPayload, field.path) !== undefined) {
        return fail('EDIT_NOT_ALLOWED', `editable field ${field.path} was removed`);
      }
      if (!valueSatisfiesField(field, edited)) {
        return fail('CONSTRAINT_VIOLATED', `editable field ${field.path} violates its constraints`);
      }
    }
  }

  return { ok: true, finalPayload: bundle.finalPayload };
}
