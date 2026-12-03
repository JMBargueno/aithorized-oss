import { jcs } from './crypto/jcs.js';

/**
 * `@aithorized/core/audit`: re-check an audit hash chain anywhere WebCrypto exists (a browser, Node 20+, Deno), with
 * nothing from `node:crypto`. The rules are the backend's (docs/02 section 5):
 *
 *   hash = "sha256:" + base64url(SHA-256(JCS({ prevHash, event })))
 *   event = { seq, ts, tenantId, type, actor?, subject?, detail? }
 *
 * and the first event of a tenant chains after `sha256:` + base64url(SHA-256("aithorized-audit-genesis")).
 */

export interface ChainedAuditEvent {
  seq: number;
  ts: string;
  tenantId: string;
  type: string;
  actor?: string;
  subject?: string;
  detail?: Record<string, unknown>;
  prevHash: string;
  hash: string;
}

export interface AuditChainResult {
  valid: boolean;
  /** Events re-hashed before the result (all of them when valid). */
  checked: number;
  /** The first event whose link or hash does not match. */
  firstBadSeq?: number;
  /** The hash the next event must chain after: the last good event's (or the starting point). */
  headHash: string;
}

const GENESIS_INPUT = 'aithorized-audit-genesis';

/** The event body exactly as it was hashed at append time. */
export function auditEventBody(event: Omit<ChainedAuditEvent, 'prevHash' | 'hash'>): Record<string, unknown> {
  const body: Record<string, unknown> = { seq: event.seq, ts: event.ts, tenantId: event.tenantId, type: event.type };
  if (event.actor !== undefined) body.actor = event.actor;
  if (event.subject !== undefined) body.subject = event.subject;
  if (event.detail !== undefined) body.detail = event.detail;
  return body;
}

/** The prevHash of a tenant's first event. */
export async function auditGenesisHash(): Promise<string> {
  return 'sha256:' + (await sha256Base64url(GENESIS_INPUT));
}

/** The hash an event must carry, given the hash it chains after. */
export async function auditEventHash(prevHash: string, event: Omit<ChainedAuditEvent, 'prevHash' | 'hash'>): Promise<string> {
  return 'sha256:' + (await sha256Base64url(jcs({ prevHash, event: auditEventBody(event) })));
}

/**
 * Re-hash consecutive events of one tenant, oldest first. Starts from the genesis unless `after` gives the hash of
 * the event just before the first one (to check a long chain page by page).
 */
export async function verifyAuditChainAsync(events: readonly ChainedAuditEvent[], after?: string): Promise<AuditChainResult> {
  let prev = after ?? (await auditGenesisHash());
  let checked = 0;
  for (const event of events) {
    if (event.prevHash !== prev || (await auditEventHash(event.prevHash, event)) !== event.hash) {
      return { valid: false, checked, firstBadSeq: event.seq, headHash: prev };
    }
    prev = event.hash;
    checked += 1;
  }
  return { valid: true, checked, headHash: prev };
}

async function sha256Base64url(text: string): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto (crypto.subtle) is not available');
  const digest = new Uint8Array(await subtle.digest('SHA-256', new TextEncoder().encode(text)));
  let binary = '';
  for (const byte of digest) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
