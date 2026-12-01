import { createHash } from 'node:crypto';
import { jcs } from './jcs.js';

/**
 * Payload and content hashing (docs/03-api-contracts.md section 1.5).
 *
 *   payloadHash      = "sha256:" + base64url(SHA-256(UTF8(JCS(payload))))
 *   finalPayloadHash = same, over the (modified) payload that may execute
 *   feedbackHash     = "sha256:" + base64url(SHA-256(UTF8(NFC(feedback))))
 *
 * The SDK, the backend and the app each compute these independently;
 * a mismatch anywhere ends the flow fail-closed.
 */

export function sha256(data: Uint8Array | string): Uint8Array {
  const hash = createHash('sha256');
  if (typeof data === 'string') hash.update(data, 'utf8');
  else hash.update(data);
  return new Uint8Array(hash.digest());
}

export function base64urlEncode(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

export function base64urlDecode(input: string): Uint8Array {
  return new Uint8Array(Buffer.from(input, 'base64url'));
}

/** "sha256:" + base64url(SHA-256(UTF8(JCS(payload)))). */
export function payloadHash(payload: unknown): string {
  return 'sha256:' + base64urlEncode(sha256(jcs(payload)));
}

/** "sha256:" + base64url(SHA-256(UTF8(NFC(feedback)))). */
export function feedbackHash(feedback: string): string {
  return 'sha256:' + base64urlEncode(sha256(feedback.normalize('NFC')));
}

/** base64url(SHA-256(raw body bytes)) for X-Aithorized-Content-SHA256 (no prefix). */
export function contentSha256(rawBody: Uint8Array | string): string {
  return base64urlEncode(sha256(rawBody));
}

/** Verify a "sha256:<b64url>" hash string against an unknown value (re-hash and compare). */
export function checkPayloadHash(payload: unknown, expected: string): boolean {
  return payloadHash(payload) === expected;
}
