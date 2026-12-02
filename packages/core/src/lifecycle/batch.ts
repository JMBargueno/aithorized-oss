import { jcs } from '../crypto/jcs.js';
import { base64urlEncode, sha256 } from '../crypto/hash.js';

export interface BatchDecision {
  requestIds: string[];
  payloadHashes: string[];
  batchHash: string;
  decision: 'APPROVE' | 'REJECT';
  signature: string;
  keyId: string;
  signerUserId?: string;
}

/**
 * Deterministic hash over a sorted list of payloadHashes for batch approvals.
 */
export function computeBatchHash(payloadHashes: readonly string[]): string {
  const canonical = jcs([...payloadHashes].sort());
  return base64urlEncode(sha256(Buffer.from(canonical, 'utf8')));
}

/**
 * Verify that a specific requestId + payloadHash belongs to a batch decision
 * and that the batchHash matches the canonical sorted payloadHashes.
 */
export function verifyBatchInclusion(
  batch: Pick<BatchDecision, 'requestIds' | 'payloadHashes' | 'batchHash'>,
  requestId: string,
  requestPayloadHash: string
): boolean {
  if (!batch.requestIds.includes(requestId)) return false;
  if (!batch.payloadHashes.includes(requestPayloadHash)) return false;
  return computeBatchHash(batch.payloadHashes) === batch.batchHash;
}
